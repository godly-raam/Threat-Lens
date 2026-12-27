# Demo guide

This guide uses controlled synthetic fixtures. It is designed for development, classroom demonstrations, and product walkthroughs—not for proving malware-detection performance.

## 1. Generate the fixtures

From the repository root:

    python create_test_samples.py

The script creates files in samples/generated/.

| File | What it is | What it demonstrates |
| --- | --- | --- |
| clean_reference.png | Flat-color raster image | Low-entropy media result |
| malicious_stego.png | Random-looking carrier with a known demo marker in red-channel LSBs | High entropy and readable LSB heuristic |
| clean_reference.pdf | Minimal synthetic PDF text structure | No selected visible tokens; should still be unverified |
| suspicious_pdf_demo.pdf | Synthetic PDF string containing /OpenAction and /JavaScript | PDF structural indicator |
| synthetic_pe_fixture.bin | Inert PE-shaped fixture with a valid-looking routing header | PE format routing and model pipeline wiring; not malware |

All generated fixtures are synthetic. The PE-shaped file contains inert data and is not a real malware sample. Do not execute it or present it as a true positive.

## 2. Run the backend

    uvicorn main:app --reload --port 8000

Use the dashboard at http://127.0.0.1:8000 or Swagger UI at http://127.0.0.1:8000/docs.

## 3. Walk through each vector

### Image path

1. Upload clean_reference.png.
2. Review entropy, LSB sample, detected format, and coverage.
3. Upload malicious_stego.png.
4. Compare the entropy and LSB output.

A readable LSB sample can occur by chance in ordinary images. The extension may show a one-file unverified download option for a complete, non-spoofed medium-risk raster result. This is a user override, not a clean verdict.

### PDF path

1. Upload clean_reference.pdf.
2. Note that no selected visible tokens does not mean the PDF is proven safe; the result remains review-required.
3. Upload suspicious_pdf_demo.pdf.
4. Review the selected /OpenAction and /JavaScript indicators.

The Edge extension may offer a user-confirmed unverified download for non-critical PDF results. High-risk, spoofed, or embedded-executable findings remain held. The API's visible-token scan is not a full-object PDF parser.

### PE path

1. Upload synthetic_pe_fixture.bin.
2. Confirm that content-based routing recognizes the PE structure.
3. Observe the model family output and Grad-CAM panel if inference completes.

The model output on this synthetic fixture is not a detection benchmark. A family name or high softmax score is not proof of malware.

## 4. Browser-extension walkthrough

1. Load the extension/ directory unpacked in Edge.
2. Open a test Gmail or WhatsApp Web conversation containing one of the generated fixtures.
3. Observe the inspection panel and the evidence.
4. Confirm that ambiguous files are held.
5. For an eligible PDF or medium-risk image review, use the explicit unverified-download action only when the source is trusted.

Test at least: preview, direct download, duplicate attachment, unsupported format, extension mismatch, large/partial attachment, and Edge service-worker restart.

## 5. Suggested demo narrative

1. The problem: file names do not guarantee file type or safety.
2. The approach: Threat Lens routes different formats to different static checks.
3. The evidence: show one image heuristic, one PDF marker, and one PE-family attribution map.
4. The decision: explain LOW, MEDIUM, HIGH, and UNKNOWN; show that incomplete or ambiguous cases remain held.
5. The boundary: explain that Threat Lens is a research prototype and does not replace antivirus, EDR, sandboxing, or endpoint controls.

Do not claim a detection rate, false-positive rate, or real-malware detection success from these synthetic fixtures.
