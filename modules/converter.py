import math

import numpy as np
from PIL import Image


def bytes_to_matrix_image(file_bytes: bytes, target_size=(224, 224)) -> Image.Image:
    """Project ordered bytes into a fixed-width grayscale image (first 256 KiB)."""
    if not file_bytes:
        raise ValueError("Empty byte sequence received.")

    sample = file_bytes[: 256 * 1024]
    width = 256
    height = int(math.ceil(len(sample) / width))

    values = np.frombuffer(sample, dtype=np.uint8)
    padded = np.pad(values, (0, width * height - len(values)), mode="constant")
    matrix = padded.reshape((height, width))

    image = Image.fromarray(matrix)
    return image.resize(target_size, Image.Resampling.NEAREST).convert("RGB")
