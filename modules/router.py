from pathlib import Path

EXECUTABLE_EXTENSIONS = {".exe", ".dll", ".sys", ".scr", ".com", ".ocx", ".cpl"}
MEDIA_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".tif", ".tiff"}
DOCUMENT_EXTENSIONS = {".pdf"}

EXTENSION_TYPES = {
    **{ext: "executable" for ext in EXECUTABLE_EXTENSIONS},
    **{ext: "media" for ext in MEDIA_EXTENSIONS},
    **{ext: "pdf" for ext in DOCUMENT_EXTENSIONS},
}


def _has_valid_pe_header(file_bytes: bytes) -> bool:
    """Validate the DOS pointer, PE signature, and Optional Header magic."""
    if len(file_bytes) < 0x40 or not file_bytes.startswith(b"MZ"):
        return False

    pe_offset = int.from_bytes(file_bytes[0x3C:0x40], byteorder="little")
    if pe_offset < 0x40 or pe_offset + 26 > len(file_bytes):
        return False
    if file_bytes[pe_offset:pe_offset + 4] != b"PE\x00\x00":
        return False

    optional_magic = int.from_bytes(
        file_bytes[pe_offset + 24:pe_offset + 26], byteorder="little"
    )
    return optional_magic in (0x10B, 0x20B)


def inspect_magic_bytes(file_bytes: bytes) -> dict:
    """Identify supported formats from their contents, never from file names."""
    if file_bytes.startswith(b"%PDF-"):
        return {"type": "pdf", "format": "PDF Document", "spoofed": False}
    if file_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        return {"type": "media", "format": "PNG Image", "spoofed": False}
    if file_bytes.startswith(b"\xff\xd8\xff"):
        return {"type": "media", "format": "JPEG Image", "spoofed": False}
    if file_bytes.startswith((b"GIF87a", b"GIF89a")):
        return {"type": "media", "format": "GIF Image", "spoofed": False}
    if file_bytes.startswith(b"BM"):
        return {"type": "media", "format": "BMP Image", "spoofed": False}
    if (
        len(file_bytes) >= 12
        and file_bytes[:4] == b"RIFF"
        and file_bytes[8:12] == b"WEBP"
    ):
        return {"type": "media", "format": "WebP Image", "spoofed": False}
    if _has_valid_pe_header(file_bytes):
        return {"type": "executable", "format": "PE / Windows Executable", "spoofed": False}
    if file_bytes.startswith(b"MZ"):
        return {"type": "unknown", "format": "Malformed or unsupported MZ binary", "spoofed": False}
    return {"type": "unknown", "format": "Generic / Unsupported Binary", "spoofed": False}


def detect_extension_spoofing(filename: str, detected_type: str) -> bool:
    """Flag extensions that disagree with detected content; catches double extensions."""
    suffixes = [suffix.lower() for suffix in Path(filename or "").suffixes]
    if not suffixes:
        return False

    final_type = EXTENSION_TYPES.get(suffixes[-1])
    if final_type is not None and final_type != detected_type:
        return True

    # An earlier suffix that conflicts with the actual format is suspicious.
    for suffix in suffixes[:-1]:
        expected_type = EXTENSION_TYPES.get(suffix)
        if expected_type is not None and expected_type != detected_type:
            return True

    return False
