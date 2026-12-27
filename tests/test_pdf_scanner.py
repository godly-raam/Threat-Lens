import json
import re
import zlib
from pathlib import Path

from create_test_samples import generate_test_samples
from modules.pdf_scanner import PDF_AUTO_ACTIONS, PDF_TOKENS, scan_pdf

ROOT = Path(__file__).resolve().parent.parent


def test_clean_fixture_has_no_selected_tokens(tmp_path):
    samples = generate_test_samples(tmp_path)
    result = scan_pdf(samples["clean_pdf"].read_bytes(), "clean_reference.pdf", False)
    assert result["risk_level"] == "UNKNOWN"
    assert result["document_metrics"]["indicators"] == []
    assert result["automatic_release_eligible"] is False


def test_suspicious_fixture_is_critical_and_reports_indicators(tmp_path):
    samples = generate_test_samples(tmp_path)
    result = scan_pdf(samples["suspicious_pdf"].read_bytes(), "suspicious_pdf_demo.pdf", False)
    assert result["risk_level"] == "CRITICAL"
    assert "javascript" in result["document_metrics"]["indicators"]
    assert "open action" in result["document_metrics"]["indicators"]


def test_compressed_stream_tokens_are_decompressed_and_found():
    payload = zlib.compress(b"/OpenAction << /S /JavaScript /JS (test) >>")
    pdf = (
        b"%PDF-1.4\n1 0 obj << /Filter /FlateDecode /Length "
        + str(len(payload)).encode()
        + b" >>\nstream\n"
        + payload
        + b"\nendstream\nendobj\n%%EOF\n"
    )
    result = scan_pdf(pdf, "compressed.pdf", False)
    assert result["risk_level"] == "CRITICAL"
    assert result["document_metrics"]["decompressed_streams"] == 1
    assert "javascript" in result["document_metrics"]["indicators"]


def test_embedded_executable_marker_is_critical():
    pdf = b"%PDF-1.4\n" + b"0" * 20 + b"MZ" + b"\x00" * 10 + b"This program cannot be run in DOS mode.\n%%EOF\n"
    result = scan_pdf(pdf, "embedded.pdf", False)
    assert result["risk_level"] == "CRITICAL"
    assert result["document_metrics"]["embedded_executable_marker"] is True


def test_extension_token_list_matches_python():
    source = (ROOT / "extension" / "inspection.js").read_text(encoding="utf-8")
    tokens = json.loads("[" + re.search(r"const PDF_TOKENS = \[(.*?)\];", source).group(1) + "]")
    auto_actions = json.loads("[" + re.search(r"const PDF_AUTO_ACTIONS = \[(.*?)\];", source).group(1) + "]")
    python_tokens = {token for group in PDF_TOKENS.values() for token in group} - set(PDF_AUTO_ACTIONS)
    assert set(tokens) == python_tokens
    assert set(auto_actions) == set(PDF_AUTO_ACTIONS)
