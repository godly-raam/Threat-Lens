import io
import re
import zlib

PDF_SCAN_LIMIT = 2 * 1024 * 1024
MAX_DECOMPRESSED_STREAMS = 64

PDF_TOKENS = {
    "javascript": ["/JavaScript", "/JS"],
    "open_action": ["/OpenAction"],
    "additional_action": ["/AA"],
    "launch": ["/Launch"],
    "embedded_file": ["/EmbeddedFile"],
    "rich_media": ["/RichMedia"],
    "submit_form": ["/SubmitForm"],
    "remote_goto": ["/GoToR"],
}
PDF_AUTO_ACTIONS = ["/OpenAction", "/AA"]


def _decompress_streams(file_bytes: bytes) -> tuple[list[str], int]:
    texts: list[str] = []
    for match in re.finditer(rb"stream\r?\n", file_bytes):
        if len(texts) >= MAX_DECOMPRESSED_STREAMS:
            break
        start = match.end()
        end = file_bytes.find(b"endstream", start)
        if end == -1:
            break
        raw = file_bytes[start:end].rstrip(b"\r\n")
        if not raw or len(raw) > PDF_SCAN_LIMIT:
            continue
        for candidate in (raw, raw[2:] if len(raw) > 2 else b""):
            try:
                decoded = zlib.decompress(candidate)
            except zlib.error:
                continue
            if decoded:
                texts.append(decoded[:PDF_SCAN_LIMIT].decode("latin-1", errors="ignore"))
            break
    return texts, len(texts)


def _pypdf_text(file_bytes: bytes) -> tuple[list[str], int]:
    try:
        from pypdf import PdfReader
        from pypdf.generic import ArrayObject, DictionaryObject, IndirectObject, StreamObject
    except Exception:
        return [], 0

    try:
        reader = PdfReader(io.BytesIO(file_bytes), strict=False)
    except Exception:
        return [], 0

    chunks: list[str] = []
    seen_indirect: set[tuple[int, int]] = set()
    seen_containers: set[int] = set()
    stack: list[object] = [reader.trailer]
    visited = 0

    while stack and visited < 5000:
        obj = stack.pop()
        visited += 1
        if isinstance(obj, IndirectObject):
            key = (obj.idnum, obj.generation)
            if key in seen_indirect:
                continue
            seen_indirect.add(key)
            try:
                obj = obj.get_object()
            except Exception:
                continue
        if isinstance(obj, (DictionaryObject, ArrayObject, StreamObject)):
            if id(obj) in seen_containers:
                continue
            seen_containers.add(id(obj))
        if isinstance(obj, (str, bytes)):
            chunks.append(obj.decode("latin-1", errors="ignore") if isinstance(obj, bytes) else obj)
        elif isinstance(obj, DictionaryObject):
            for key, value in obj.items():
                chunks.append(str(key))
                stack.append(value)
        elif isinstance(obj, ArrayObject):
            stack.extend(obj)
        elif isinstance(obj, StreamObject):
            try:
                data = obj.get_data()
                if isinstance(data, bytes):
                    chunks.append(data[:PDF_SCAN_LIMIT].decode("latin-1", errors="ignore"))
            except Exception:
                pass
            try:
                stack.extend(obj.items())
            except Exception:
                pass

    try:
        pages = reader.get_num_pages()
    except Exception:
        pages = 0
    return chunks, pages


def _find_tokens(text: str) -> dict[str, bool]:
    return {
        name: any(re.search(re.escape(token) + r"\b", text) for token in tokens)
        for name, tokens in PDF_TOKENS.items()
    }


def scan_pdf(file_bytes: bytes, filename: str, spoofed: bool) -> dict:
    if not file_bytes.startswith(b"%PDF-"):
        raise ValueError("The selected document does not contain a valid PDF header.")

    visible_bytes = file_bytes[:PDF_SCAN_LIMIT]
    visible = visible_bytes.decode("latin-1", errors="ignore")
    stream_texts, decompressed_count = _decompress_streams(file_bytes)
    pypdf_chunks, pypdf_pages = _pypdf_text(file_bytes)
    combined = "\n".join([visible, *stream_texts, *pypdf_chunks])

    tokens = _find_tokens(combined)
    markers = [name.replace("_", " ") for name, found in tokens.items() if found]
    auto_open = tokens["open_action"] or tokens["additional_action"]

    embedded_exe = False
    marker_index = combined.find("This program cannot be run")
    if marker_index >= 0:
        embedded_exe = combined.rfind("MZ", max(0, marker_index - 512), marker_index) >= 0

    page_count = pypdf_pages or len(re.findall(r"/Type\s*/Page\b", combined)) or 1
    severe_combination = (
        tokens["launch"]
        or embedded_exe
        or (auto_open and (tokens["javascript"] or tokens["embedded_file"]))
    )

    if severe_combination:
        risk, verdict = "CRITICAL", "HIGH-RISK PDF STRUCTURAL INDICATORS"
    elif markers:
        risk, verdict = "MEDIUM", "PDF STRUCTURAL INDICATORS — REVIEW"
    else:
        risk, verdict = "UNKNOWN", "NO SELECTED PDF TOKENS FOUND — REVIEW REQUIRED"

    inspected_bytes = min(len(file_bytes), PDF_SCAN_LIMIT)
    return {
        "threat_vector": "Vector C (PDF Structural Inspection)",
        "filename": filename,
        "detected_format": "PDF Document",
        "extension_spoofed": spoofed,
        "verdict": verdict,
        "risk_level": risk,
        "malware_family": None,
        "closest_match_family": None,
        "confidence": None,
        "binary_matrix_base64": None,
        "gradcam_heatmap_base64": None,
        "media_metrics": None,
        "inspection_coverage": {
            "original_size_bytes": len(file_bytes),
            "inspected_bytes": inspected_bytes,
            "complete": len(file_bytes) <= PDF_SCAN_LIMIT,
            "method": "visible-byte token scan with stream decompression",
        },
        "automatic_release_eligible": False,
        "triage_status": "REVIEW_REQUIRED",
        "document_metrics": {
            "page_count_estimate": page_count,
            "indicators": markers,
            "embedded_executable_marker": embedded_exe,
            "full_object_scan": False,
            "decompressed_streams": decompressed_count,
            "inspection_scope": (
                "Visible bytes plus decompressed Flate streams when present. "
                "Encrypted or unsupported filters are not decoded."
            ),
        },
    }
