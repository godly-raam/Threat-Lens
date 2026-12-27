import io
import math

from PIL import Image

NO_LSB_TEXT = "No readable LSB text in sampled pixels."
LSB_SAMPLE_PIXELS = 2048


def _entropy_from_histogram(histogram) -> tuple[float, str]:
    total = int(sum(histogram))
    if total <= 0:
        return 0.0, "LOW (Empty File)"
    entropy = 0.0
    for count in histogram:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    if entropy > 7.5:
        risk = "HIGH (Encrypted/Obfuscated Payload Risk)"
    elif entropy >= 6.8:
        risk = "MEDIUM (Suspicious or Dense Noise)"
    else:
        risk = "LOW (Standard Structure)"
    return entropy, risk


def _lsb_text_sample(rgb_image: Image.Image) -> str:
    raw = rgb_image.tobytes()
    limit = min(len(raw), LSB_SAMPLE_PIXELS * 3)
    bits = "".join(str(raw[offset] & 1) for offset in range(0, limit, 3))
    extracted = []
    for offset in range(0, len(bits) - 7, 8):
        value = int(bits[offset:offset + 8], 2)
        extracted.append(chr(value) if 32 <= value <= 126 else ".")
    sample = "".join(extracted).strip(".")
    return sample[:160] if sample else NO_LSB_TEXT


def inspect_raster_image(file_bytes: bytes):
    try:
        with Image.open(io.BytesIO(file_bytes)) as source:
            source.load()
            rgb_image = source.convert("RGB")
        entropy, entropy_risk = _entropy_from_histogram(rgb_image.convert("L").histogram())
        lsb_sample = _lsb_text_sample(rgb_image)
        return entropy, entropy_risk, lsb_sample, rgb_image
    except Exception as exc:
        raise ValueError(f"Invalid or unsupported raster image: {exc}") from exc
