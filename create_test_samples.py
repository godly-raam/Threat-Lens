import struct
from pathlib import Path

import numpy as np
from PIL import Image

DEFAULT_OUTPUT_DIR = Path(__file__).resolve().parent / "samples" / "generated"


def generate_test_samples(output_dir: Path | str = DEFAULT_OUTPUT_DIR) -> dict[str, Path]:
    """Generate deterministic, harmless fixtures for the Threat Lens demo."""
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    print("[*] Generating controlled Threat Lens test artifacts...\n")

    clean_data = np.zeros((300, 300, 3), dtype=np.uint8)
    clean_data[:, :] = [45, 85, 125]
    clean_image = output_dir / "clean_reference.png"
    Image.fromarray(clean_data).save(clean_image)
    print(f"[+] {clean_image.name} — expected low entropy")

    rng = np.random.default_rng(20261212)
    noise = rng.integers(0, 256, (300, 300, 3), dtype=np.uint8)
    payload = b"THREATLENS_DEMO_LSB_PAYLOAD::STATIC_TEST_ONLY"
    red = noise[:, :, 0].reshape(-1).astype(np.uint8)
    for bit_index in range(len(payload) * 8):
        byte_value = payload[bit_index // 8]
        bit_value = (byte_value >> (7 - (bit_index % 8))) & 1
        red[bit_index] = (red[bit_index] & 0xFE) | bit_value
    noise[:, :, 0] = red.reshape((300, 300))
    stego_image = output_dir / "malicious_stego.png"
    Image.fromarray(noise).save(stego_image)
    print(f"[+] {stego_image.name} — high-entropy carrier with a known demo marker")

    # Synthetic PDF text fixtures with real newline bytes, not exploit payloads.
    clean_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
        b"%%EOF\n"
    )
    clean_pdf_path = output_dir / "clean_reference.pdf"
    clean_pdf_path.write_bytes(clean_pdf)
    print(f"[+] {clean_pdf_path.name} — no selected active-content tokens")

    suspicious_pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj << /Type /Catalog /Pages 2 0 R /OpenAction << /S /JavaScript /JS (THREATLENS_DEMO_MARKER) >> >> endobj\n"
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n"
        b"3 0 obj << /Type /Page /Parent 2 0 R >> endobj\n"
        b"%%EOF\n"
    )
    suspicious_pdf_path = output_dir / "suspicious_pdf_demo.pdf"
    suspicious_pdf_path.write_bytes(suspicious_pdf)
    print(f"[+] {suspicious_pdf_path.name} — synthetic /OpenAction + /JavaScript markers")

    # Inert PE-shaped bytes. The .bin extension discourages accidental execution.
    pe = bytearray(0x80)
    pe[:16] = b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff\x00\x00"
    pe[0x3C:0x40] = struct.pack("<I", 0x80)
    pe.extend(b"PE\x00\x00")
    pe.extend(struct.pack("<HHIIIHH", 0x014C, 3, 0, 0, 0, 0x00E0, 0x010F))

    optional_header = bytearray(0xE0)
    optional_header[0:2] = struct.pack("<H", 0x010B)
    optional_header[2] = 14
    optional_header[16:20] = struct.pack("<I", 0x1000)
    optional_header[20:24] = struct.pack("<I", 0x1000)
    optional_header[24:28] = struct.pack("<I", 0x2000)
    optional_header[28:32] = struct.pack("<I", 0x00400000)
    optional_header[32:36] = struct.pack("<I", 0x1000)
    optional_header[36:40] = struct.pack("<I", 0x0200)
    pe.extend(optional_header)
    pe.extend(b"UPX0\x00\x00\x00\x00")
    pe.extend(rng.bytes(12_000))
    pe.extend(b"UPX1\x00\x00\x00\x00")
    pe.extend(rng.bytes(28_000))

    pe_path = output_dir / "synthetic_pe_fixture.bin"
    pe_path.write_bytes(pe)
    print(f"[+] {pe_path.name} — inert PE-shaped fixture (not malware)")

    print("\n[✓] Demo test artifacts generated.")
    return {
        "clean_image": clean_image,
        "stego_image": stego_image,
        "clean_pdf": clean_pdf_path,
        "suspicious_pdf": suspicious_pdf_path,
        "pe_fixture": pe_path,
    }


if __name__ == "__main__":
    generate_test_samples()
