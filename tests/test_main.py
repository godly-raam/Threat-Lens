import hashlib
import io
import struct

from fastapi.testclient import TestClient
from PIL import Image

import main
from create_test_samples import generate_test_samples
from modules import config

client = TestClient(main.app)


def png_bytes(color=(80, 80, 80)):
    buffer = io.BytesIO()
    Image.new("RGB", (32, 32), color).save(buffer, format="PNG")
    return buffer.getvalue()


def make_pe_fixture():
    data = bytearray(0x80)
    data[:2] = b"MZ"
    data[0x3C:0x40] = struct.pack("<I", 0x80)
    data.extend(b"PE\x00\x00")
    data.extend(bytes(20))
    data.extend(struct.pack("<H", 0x10B))
    return bytes(data)


def post_file(name, content, mode="auto", headers=None):
    return client.post(
        "/api/analyze",
        files={"file": (name, content)},
        data={"analysis_mode": mode},
        headers=headers or {},
    )


def test_health_and_index_report_version():
    response = client.get("/health")
    assert response.status_code == 200
    body = response.json()
    assert body["service"] == "Threat Lens"
    assert body["version"] == config.APP_VERSION
    assert response.headers.get("x-request-id")


def test_single_image_analysis_returns_hash_and_release_policy():
    content = png_bytes()
    response = post_file("clean.png", content)
    assert response.status_code == 200
    body = response.json()
    assert body["risk_level"] == "LOW"
    assert body["automatic_release_eligible"] is True
    assert body["sha256"] == hashlib.sha256(content).hexdigest()
    assert body["file_size"] == len(content)


def test_pdf_analysis_returns_document_metrics(tmp_path):
    samples = generate_test_samples(tmp_path)
    content = samples["suspicious_pdf"].read_bytes()
    response = post_file("suspicious_pdf_demo.pdf", content)
    assert response.status_code == 200
    body = response.json()
    assert body["risk_level"] == "CRITICAL"
    assert body["document_metrics"]["indicators"]


def test_extension_spoofing_is_flagged_in_media_result():
    response = post_file("invoice.pdf", png_bytes())
    assert response.status_code == 200
    body = response.json()
    assert body["extension_spoofed"] is True
    assert body["risk_level"] == "MEDIUM"
    assert body["automatic_release_eligible"] is False


def test_request_validation_errors():
    assert post_file("x.bin", b"not a supported format").status_code == 415
    assert post_file("x.png", b"", mode="auto").status_code == 400
    assert post_file("x.png", b"", mode="bogus").status_code == 400
    assert post_file("x.png", png_bytes(), mode="executable").status_code == 400
    assert post_file("x.pdf", png_bytes(), mode="document").status_code == 400


def test_executable_analysis_uses_lazy_classifier(monkeypatch):
    class FakeClassifier:
        def predict(self, image):
            return {
                "pred_idx": 0,
                "family": "TestFamily",
                "confidence": 92.5,
                "verdict": "HIGH-CONFIDENCE FAMILY MATCH — REVIEW",
                "risk_level": "HIGH",
                "tensor": None,
                "energy": -1.25,
            }

    monkeypatch.setattr(main, "get_classifier", lambda: FakeClassifier())
    monkeypatch.setattr(main, "_gradcam", lambda *args: "aGVsbG8=")
    response = post_file("sample.exe", make_pe_fixture())
    assert response.status_code == 200
    body = response.json()
    assert body["malware_family"] == "TestFamily"
    assert body["model_energy"] == -1.25
    assert body["pe_metrics"]["sections"] == []
    assert body["automatic_release_eligible"] is False


def test_batch_analysis_and_limits(tmp_path):
    response = client.post(
        "/api/analyze/batch",
        files=[("files", ("a.png", png_bytes())), ("files", ("b.png", png_bytes((90, 90, 90))))],
        data={"analysis_mode": "auto"},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["processed_files"] == 2
    assert all(item["sha256"] for item in body["batch_triage_results"])

    too_many = [("files", (f"f{i}.png", png_bytes())) for i in range(13)]
    response = client.post("/api/analyze/batch", files=too_many, data={"analysis_mode": "auto"})
    assert response.status_code == 413

    response = client.post(
        "/api/analyze/batch",
        files=[("files", ("a.png", png_bytes()))],
        data={"analysis_mode": "bogus"},
    )
    assert response.status_code == 400


def test_optional_api_key_and_rate_limit(monkeypatch):
    monkeypatch.setattr(config, "API_KEY", "test-secret")
    assert post_file("a.png", png_bytes()).status_code == 401
    assert post_file("a.png", png_bytes(), headers={"X-API-Key": "test-secret"}).status_code == 200
    monkeypatch.setattr(config, "API_KEY", "")

    main._rate_limit_hits.clear()
    monkeypatch.setattr(config, "RATE_LIMIT_PER_MINUTE", 1)
    assert post_file("a.png", png_bytes()).status_code == 200
    assert post_file("a.png", png_bytes()).status_code == 429
    main._rate_limit_hits.clear()


def test_report_export_endpoint():
    result = {"sha256": "a" * 64, "verdict": "test"}
    response = client.post("/api/report", json=result)
    assert response.status_code == 200
    assert "attachment" in response.headers["content-disposition"]
    body = response.json()
    assert body["tool"] == "Threat Lens"
    assert body["analysis"]["verdict"] == "test"
