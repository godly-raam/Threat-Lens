import asyncio
import base64
import hashlib
import io
import logging
import os
import threading
import time
import uuid
from datetime import UTC, datetime
from typing import Annotated

from fastapi import Body, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from PIL import Image, UnidentifiedImageError
from starlette.concurrency import run_in_threadpool

from modules import config
from modules.briefing import apply_release_policy
from modules.converter import bytes_to_matrix_image
from modules.media_inspector import NO_LSB_TEXT, inspect_raster_image
from modules.pdf_scanner import scan_pdf
from modules.pe_inspector import inspect_pe
from modules.router import detect_extension_spoofing, inspect_magic_bytes

APP_VERSION = config.APP_VERSION
LOGGER = logging.getLogger("threatlens")
ANALYSIS_SEMAPHORE = asyncio.Semaphore(config.MAX_CONCURRENT_ANALYSES)
MODEL_LOCK = threading.RLock()
Image.MAX_IMAGE_PIXELS = config.MAX_IMAGE_PIXELS
VALID_MODES = {"auto", "executable", "media", "document"}

logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO").upper())

app = FastAPI(
    title=f"{config.APP_NAME} Multi-Vector Threat Detection Engine",
    version=APP_VERSION,
    description=(
        "Execution-free static triage for PE binaries, raster media, and PDF "
        "structural indicators. Confidence bands are triage heuristics, not "
        "a substitute for endpoint quarantine or dynamic analysis."
    ),
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type", "X-API-Key"],
)

_classifier = None
_rate_limit_lock = threading.Lock()
_rate_limit_hits: dict[str, list[float]] = {}


class BadRequestError(ValueError):
    pass


class UnsupportedContentError(ValueError):
    pass


def _rate_limited(client_key: str) -> bool:
    limit = config.RATE_LIMIT_PER_MINUTE
    if limit <= 0:
        return False
    now = time.monotonic()
    with _rate_limit_lock:
        hits = [stamp for stamp in _rate_limit_hits.get(client_key, []) if now - stamp < 60.0]
        if len(hits) >= limit:
            _rate_limit_hits[client_key] = hits
            return True
        hits.append(now)
        _rate_limit_hits[client_key] = hits
        if len(_rate_limit_hits) > 5000:
            for key in list(_rate_limit_hits)[:1000]:
                _rate_limit_hits.pop(key, None)
    return False


@app.middleware("http")
async def request_guard(request: Request, call_next):
    request_id = uuid.uuid4().hex[:12]
    started = time.perf_counter()
    path = request.url.path

    if path.startswith("/api/"):
        if config.API_KEY and request.headers.get("x-api-key") != config.API_KEY:
            return JSONResponse(
                {"detail": "Missing or invalid API key."},
                status_code=401,
                headers={"X-Request-ID": request_id},
            )
        client_key = request.client.host if request.client else "unknown"
        if _rate_limited(client_key):
            return JSONResponse(
                {"detail": "Rate limit exceeded. Retry shortly."},
                status_code=429,
                headers={"Retry-After": "60", "X-Request-ID": request_id},
            )

    response = await call_next(request)
    response.headers["X-Request-ID"] = request_id
    LOGGER.info(
        "request_id=%s method=%s path=%s status=%s duration_ms=%.1f",
        request_id,
        request.method,
        path,
        response.status_code,
        (time.perf_counter() - started) * 1000,
    )
    return response


def get_classifier():
    global _classifier
    with MODEL_LOCK:
        if _classifier is None:
            from modules.classifier import MalwareClassifier

            _classifier = MalwareClassifier(
                model_path=config.MODEL_PATH,
                classes_path=config.CLASSES_PATH,
                confidence_threshold=config.CONFIDENCE_THRESHOLD,
            )
    return _classifier


def _gradcam(classifier, tensor, pred_idx: int, matrix_image: Image.Image) -> str:
    from modules.explainability import generate_gradcam_base64

    return generate_gradcam_base64(classifier, tensor, pred_idx, matrix_image)


def _run_inference(matrix_image: Image.Image):
    # Model forward/backward hooks share one instance; lock both calls as a unit.
    with MODEL_LOCK:
        classifier = get_classifier()
        prediction = classifier.predict(matrix_image)
        heatmap_b64 = _gradcam(
            classifier, prediction["tensor"], prediction["pred_idx"], matrix_image
        )
    return prediction, heatmap_b64


def _image_to_base64(pil_image: Image.Image) -> str:
    buffer = io.BytesIO()
    pil_image.save(buffer, format="PNG")
    return base64.b64encode(buffer.getvalue()).decode("utf-8")


def _add_file_identity(result: dict, file_bytes: bytes) -> dict:
    result["sha256"] = hashlib.sha256(file_bytes).hexdigest()
    result["file_size"] = len(file_bytes)
    return result


@app.get("/")
async def serve_index():
    if os.path.exists("index.html"):
        return FileResponse("index.html")
    return {
        "status": "online",
        "service": f"{config.APP_NAME} Multi-Vector Threat Detection Engine",
        "version": APP_VERSION,
        "docs": "/docs",
    }


@app.get("/health")
async def health():
    return {"status": "ok", "service": config.APP_NAME, "version": APP_VERSION}


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    return Response(status_code=204)


def _validate_mode(analysis_mode: str) -> None:
    if analysis_mode not in VALID_MODES:
        raise BadRequestError(
            "Unsupported analysis mode. Choose auto, executable, media, or document."
        )


def evaluate_single_file(file_bytes: bytes, filename: str, analysis_mode: str = "auto") -> dict:
    if not file_bytes:
        raise BadRequestError("Empty file uploaded.")
    _validate_mode(analysis_mode)

    route = inspect_magic_bytes(file_bytes)
    spoofed = detect_extension_spoofing(filename, route["type"])

    if analysis_mode == "auto":
        selected_type = route["type"]
    elif analysis_mode == "executable":
        if route["type"] != "executable":
            raise BadRequestError(
                "Vector A requires a valid PE file (MZ + PE header). Use Auto-Detect for this file."
            )
        selected_type = "executable"
    elif analysis_mode == "media":
        if route["type"] != "media":
            raise BadRequestError(
                "Vector B requires a supported PNG, JPEG, GIF, BMP, or WebP image."
            )
        selected_type = "media"
    else:
        if route["type"] != "pdf":
            raise BadRequestError("Vector C requires a PDF document with a %PDF header.")
        selected_type = "pdf"

    if selected_type == "pdf":
        try:
            result = scan_pdf(file_bytes, filename, spoofed)
        except ValueError as exc:
            raise UnsupportedContentError(str(exc)) from exc
        return apply_release_policy(_add_file_identity(result, file_bytes))

    if selected_type == "media":
        entropy, entropy_risk, lsb_sample, media_image = inspect_raster_image(file_bytes)
        media_image = media_image.resize((224, 224), Image.Resampling.BILINEAR)
        media_b64 = _image_to_base64(media_image)

        if entropy_risk.startswith("HIGH"):
            risk, verdict = "HIGH", "HIGH-ENTROPY MEDIA — INSPECT"
        elif entropy_risk.startswith("MEDIUM"):
            risk, verdict = "MEDIUM", "MEDIA ENTROPY INDICATOR — REVIEW"
        else:
            risk, verdict = "LOW", "NO CONFIGURED MEDIA INDICATOR FOUND"

        if lsb_sample and lsb_sample != NO_LSB_TEXT and risk == "LOW":
            risk, verdict = "MEDIUM", "READABLE LSB SAMPLE — REVIEW"

        result = {
            "threat_vector": "Vector B (Auxiliary Media Inspection)",
            "filename": filename,
            "detected_format": route["format"],
            "extension_spoofed": spoofed,
            "verdict": verdict,
            "risk_level": risk,
            "malware_family": None,
            "closest_match_family": None,
            "confidence": None,
            "binary_matrix_base64": f"data:image/png;base64,{media_b64}",
            "gradcam_heatmap_base64": None,
            "media_metrics": {
                "shannon_entropy": round(entropy, 4),
                "entropy_risk": entropy_risk,
                "lsb_extracted_sample": lsb_sample,
            },
            "inspection_coverage": {
                "original_size_bytes": len(file_bytes),
                "inspected_bytes": len(file_bytes),
                "complete": True,
                "method": "decoded full raster pixel plane",
            },
        }
        return apply_release_policy(_add_file_identity(result, file_bytes))

    if selected_type == "executable":
        try:
            matrix_image = bytes_to_matrix_image(file_bytes)
            matrix_b64 = _image_to_base64(matrix_image)
            prediction, heatmap_b64 = _run_inference(matrix_image)
        except (UnidentifiedImageError, OSError) as exc:
            raise UnsupportedContentError(
                f"Unable to construct a binary texture image: {exc}"
            ) from exc
        except Exception as exc:
            raise RuntimeError(
                f"Model inference or Grad-CAM failed: {type(exc).__name__}: {exc}"
            ) from exc

        detected_family = prediction["family"]
        inspected_bytes = min(len(file_bytes), 256 * 1024)
        result = {
            "threat_vector": "Executable Binary Analysis",
            "filename": filename,
            "detected_format": route["format"],
            "extension_spoofed": spoofed,
            "verdict": prediction["verdict"],
            "risk_level": prediction["risk_level"],
            "malware_family": detected_family,
            "closest_match_family": detected_family,
            "confidence": round(prediction["confidence"], 2),
            "model_energy": round(prediction.get("energy", 0.0), 4),
            "binary_matrix_base64": f"data:image/png;base64,{matrix_b64}",
            "gradcam_heatmap_base64": f"data:image/png;base64,{heatmap_b64}",
            "media_metrics": None,
            "pe_metrics": inspect_pe(file_bytes),
            "inspection_coverage": {
                "original_size_bytes": len(file_bytes),
                "inspected_bytes": inspected_bytes,
                "complete": len(file_bytes) <= 256 * 1024,
                "method": "first 256 KiB byte projection",
            },
            "triage_note": (
                "The score is the model's top softmax family confidence. "
                "The 70%/80% bands are heuristic triage thresholds and are not calibrated malware probabilities."
            ),
        }
        return apply_release_policy(_add_file_identity(result, file_bytes))

    raise UnsupportedContentError(
        f"Unsupported file content ({route['format']}). Supported formats: PE, PNG, JPEG, GIF, BMP, WebP, and PDF."
    )


async def read_limited_upload(upload: UploadFile, limit: int = config.MAX_UPLOAD_BYTES) -> bytes:
    content = await upload.read(limit + 1)
    if len(content) > limit:
        raise HTTPException(
            status_code=413,
            detail=f"File exceeds the {limit // (1024 * 1024)} MB upload limit.",
        )
    return content


@app.post("/api/analyze")
async def analyze_file(
    file: Annotated[UploadFile, File()],
    analysis_mode: Annotated[str, Form()] = "auto",
):
    file_bytes = await read_limited_upload(file)
    if not file_bytes:
        raise HTTPException(status_code=400, detail="Empty file uploaded.")
    try:
        _validate_mode(analysis_mode)
    except BadRequestError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    try:
        async with ANALYSIS_SEMAPHORE:
            return await run_in_threadpool(
                evaluate_single_file,
                file_bytes,
                file.filename or "unknown_file",
                analysis_mode,
            )
    except BadRequestError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except UnsupportedContentError as exc:
        raise HTTPException(status_code=415, detail=str(exc)) from exc
    except HTTPException:
        raise
    except Exception:
        LOGGER.exception("Threat Lens single-file analysis failed")
        raise HTTPException(
            status_code=500,
            detail="Analysis failed. The file was not approved; retry or use manual review.",
        ) from None


@app.post("/api/analyze/batch")
async def analyze_batch(
    files: Annotated[list[UploadFile], File()],
    analysis_mode: Annotated[str, Form()] = "auto",
):
    if not files:
        raise HTTPException(status_code=400, detail="No files uploaded.")
    if len(files) > config.MAX_BATCH_FILES:
        raise HTTPException(
            status_code=413, detail=f"Batch limit is {config.MAX_BATCH_FILES} files."
        )
    try:
        _validate_mode(analysis_mode)
    except BadRequestError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    batch_data = []
    total_bytes = 0
    for uploaded_file in files:
        filename = uploaded_file.filename or "unknown_target"
        try:
            file_bytes = await read_limited_upload(uploaded_file)
            total_bytes += len(file_bytes)
            if total_bytes > config.MAX_BATCH_TOTAL_BYTES:
                raise HTTPException(
                    status_code=413,
                    detail=f"Combined batch size exceeds {config.MAX_BATCH_TOTAL_BYTES // (1024 * 1024)} MB.",
                )
            if not file_bytes:
                raise BadRequestError("Empty file uploaded.")

            async with ANALYSIS_SEMAPHORE:
                result = await run_in_threadpool(
                    evaluate_single_file, file_bytes, filename, analysis_mode
                )
            metrics = result.get("media_metrics") or {}
            batch_data.append(
                {
                    "filename": result["filename"],
                    "status": "PROCESSED",
                    "threat_vector": result["threat_vector"],
                    "detected_format": result["detected_format"],
                    "extension_spoofed": result["extension_spoofed"],
                    "verdict": result["verdict"],
                    "risk_level": result["risk_level"],
                    "malware_family": result["malware_family"],
                    "confidence": result["confidence"],
                    "shannon_entropy": metrics.get("shannon_entropy"),
                    "sha256": result["sha256"],
                    "file_size": result["file_size"],
                    "triage_status": result["triage_status"],
                    "automatic_release_eligible": result["automatic_release_eligible"],
                    "inspection_coverage": result["inspection_coverage"],
                    "error": None,
                }
            )
        except HTTPException:
            raise
        except Exception:
            batch_data.append(
                {
                    "filename": filename,
                    "status": "FAILED",
                    "threat_vector": None,
                    "detected_format": "Not analyzed",
                    "extension_spoofed": False,
                    "verdict": "NOT ANALYZED",
                    "risk_level": "UNKNOWN",
                    "malware_family": None,
                    "closest_match_family": None,
                    "confidence": None,
                    "shannon_entropy": None,
                    "sha256": None,
                    "file_size": None,
                    "triage_status": "REVIEW_REQUIRED",
                    "automatic_release_eligible": False,
                    "inspection_coverage": {"complete": False},
                    "error": "Analysis failed; manual review is required.",
                }
            )

    return {
        "total_files_analyzed": len(batch_data),
        "processed_files": sum(1 for item in batch_data if item["status"] == "PROCESSED"),
        "failed_files": sum(1 for item in batch_data if item["status"] == "FAILED"),
        "batch_triage_results": batch_data,
    }


@app.post("/api/report")
async def export_report(result: Annotated[dict, Body()]):
    sha256 = str(result.get("sha256") or "unknown")
    report = {
        "tool": config.APP_NAME,
        "version": APP_VERSION,
        "exported_at": datetime.now(UTC).isoformat(),
        "disclaimer": "Static triage output. This export does not quarantine a file or isolate a host.",
        "analysis": result,
    }
    filename = f"threatlens-report-{sha256[:12]}.json"
    return JSONResponse(
        report,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
