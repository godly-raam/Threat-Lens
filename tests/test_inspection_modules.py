import io
import struct

import numpy as np
from PIL import Image

from modules.converter import bytes_to_matrix_image
from modules.media_inspector import inspect_raster_image
from modules.router import detect_extension_spoofing, inspect_magic_bytes


def make_pe32_fixture():
    data = bytearray(0x80)
    data[:2] = bytes.fromhex("4d5a")
    data[0x3C:0x40] = struct.pack("<I", 0x80)
    data.extend(bytes.fromhex("50450000"))
    data.extend(bytes(20))
    data.extend(struct.pack("<H", 0x10B))
    return bytes(data)


def image_bytes(array, fmt="PNG"):
    buffer = io.BytesIO()
    Image.fromarray(array).save(buffer, format=fmt)
    return buffer.getvalue()


def test_pe_magic_router_requires_valid_header():
    pe = make_pe32_fixture()
    assert inspect_magic_bytes(pe)["type"] == "executable"
    assert inspect_magic_bytes(b"MZ" + bytes(100))["type"] == "unknown"


def test_pdf_and_raster_magic_bytes_are_detected():
    assert inspect_magic_bytes(bytes.fromhex("255044462d312e37"))["type"] == "pdf"
    assert inspect_magic_bytes(bytes.fromhex("89504e470d0a1a0a") + bytes(8))["type"] == "media"


def test_extension_spoof_and_double_extension_are_flagged():
    pe = make_pe32_fixture()
    assert detect_extension_spoofing("invoice.pdf", inspect_magic_bytes(pe)["type"])
    assert detect_extension_spoofing("invoice.pdf.exe", inspect_magic_bytes(pe)["type"])
    assert not detect_extension_spoofing("setup.exe", inspect_magic_bytes(pe)["type"])


def test_fixed_width_projection_returns_model_input_shape():
    image = bytes_to_matrix_image(bytes(range(256)) * 20)
    assert image.size == (224, 224)
    assert image.mode == "RGB"


def test_entropy_bands_for_uniform_and_random_images():
    uniform = np.full((64, 64, 3), 80, dtype=np.uint8)
    random_image = np.random.default_rng(42).integers(0, 256, (64, 64, 3), dtype=np.uint8)
    _, low_risk, _, _ = inspect_raster_image(image_bytes(uniform))
    entropy, high_risk, _, _ = inspect_raster_image(image_bytes(random_image))
    assert low_risk.startswith("LOW")
    assert entropy > 7.5
    assert high_risk.startswith("HIGH")


def test_lsb_sampler_recovers_known_marker():
    marker = b"THREATLENS_DEMO"
    carrier = np.full((64, 64, 3), 100, dtype=np.uint8)
    red = carrier[:, :, 0].reshape(-1)
    for bit_index in range(len(marker) * 8):
        bit = (marker[bit_index // 8] >> (7 - bit_index % 8)) & 1
        red[bit_index] = (red[bit_index] & 0xFE) | bit
    carrier[:, :, 0] = red.reshape((64, 64))
    _, _, lsb, _ = inspect_raster_image(image_bytes(carrier))
    assert lsb.startswith("THREATLENS_DEMO")


def test_media_inspector_returns_decoded_preview():
    image = np.full((64, 64, 3), 80, dtype=np.uint8)
    payload = image_bytes(image, fmt="JPEG")
    _, risk, _, preview = inspect_raster_image(payload)
    assert risk.startswith("LOW")
    assert preview.mode == "RGB"
    assert preview.size == (64, 64)
