# Demo samples

This directory contains controlled, synthetic demonstration inputs.

Run from the repository root:

    python create_test_samples.py

Generated files are placed in generated/:

| File | Description |
| --- | --- |
| clean_reference.png | Flat-color, low-entropy reference image |
| malicious_stego.png | Synthetic high-entropy image with a known LSB demo marker |
| clean_reference.pdf | Minimal synthetic PDF with no selected visible tokens |
| suspicious_pdf_demo.pdf | Synthetic PDF containing /OpenAction and /JavaScript text markers |
| synthetic_pe_fixture.bin | Inert PE-shaped binary fixture for format routing and pipeline demonstrations |

These fixtures are not real malware and do not establish model accuracy or detection performance. The PE-shaped binary is a synthetic structure test, not an executable malware sample. Do not run it.
