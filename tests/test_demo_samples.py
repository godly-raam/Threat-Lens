from create_test_samples import generate_test_samples


def test_generated_demo_pdfs_use_real_line_breaks_and_expected_markers(tmp_path):
    samples = generate_test_samples(tmp_path)

    clean_pdf = samples["clean_pdf"].read_bytes()
    suspicious_pdf = samples["suspicious_pdf"].read_bytes()

    assert clean_pdf.startswith(b"%PDF-1.4\n")
    assert b"\\n" not in clean_pdf
    assert b"/OpenAction" not in clean_pdf
    assert b"/OpenAction" in suspicious_pdf
    assert b"/JavaScript" in suspicious_pdf
    assert b"\\n" not in suspicious_pdf


def test_synthetic_pe_fixture_is_inert_and_routes_by_content(tmp_path):
    from modules.router import inspect_magic_bytes

    samples = generate_test_samples(tmp_path)
    payload = samples["pe_fixture"].read_bytes()

    assert samples["pe_fixture"].suffix == ".bin"
    assert payload.startswith(b"MZ")
    assert inspect_magic_bytes(payload)["type"] == "executable"
