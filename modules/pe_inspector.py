import math
from collections import Counter

HIGH_ENTROPY_THRESHOLD = 7.2
MAX_SECTIONS = 32
MAX_IMPORTS = 64
PACKER_SECTION_NAMES = {"UPX", "UPX0", "UPX1", "UPX2", ".PACKED", "ASPACK", ".MPRESS", "MPRESS", "PETITE", "NSP0"}


def _entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "little")


def _u32(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 4], "little")


def _rva_to_offset(rva: int, sections: list[dict]) -> int | None:
    for section in sections:
        virtual_address = section["virtual_address"]
        span = max(section["virtual_size"], section["raw_size"])
        if virtual_address <= rva < virtual_address + span:
            delta = rva - virtual_address
            if delta < section["raw_size"]:
                return section["raw_pointer"] + delta
    return None


def _read_c_string(file_bytes: bytes, offset: int, limit: int = 96) -> str:
    if offset < 0 or offset >= len(file_bytes):
        return ""
    end = file_bytes.find(b"\x00", offset, min(len(file_bytes), offset + limit))
    if end == -1:
        end = min(len(file_bytes), offset + limit)
    return file_bytes[offset:end].decode("latin-1", errors="ignore").strip()


def inspect_pe(file_bytes: bytes) -> dict:
    metrics: dict = {
        "sections": [],
        "imports": [],
        "packer_hints": [],
        "authenticode_present": False,
        "max_section_entropy": 0.0,
        "parse_error": None,
    }
    try:
        if len(file_bytes) < 0x40 or not file_bytes.startswith(b"MZ"):
            raise ValueError("Missing DOS header.")
        pe_offset = _u32(file_bytes, 0x3C)
        if pe_offset + 24 > len(file_bytes) or file_bytes[pe_offset:pe_offset + 4] != b"PE\x00\x00":
            raise ValueError("Missing PE signature.")

        num_sections = min(_u16(file_bytes, pe_offset + 6), MAX_SECTIONS)
        size_of_optional = _u16(file_bytes, pe_offset + 20)
        optional = pe_offset + 24
        if optional + size_of_optional > len(file_bytes):
            raise ValueError("Truncated optional header.")
        magic = _u16(file_bytes, optional)
        if magic == 0x10B:
            data_dir_offset = optional + 96
            dir_count_offset = optional + 92
        elif magic == 0x20B:
            data_dir_offset = optional + 112
            dir_count_offset = optional + 108
        else:
            raise ValueError("Unknown optional-header magic.")

        dir_count = min(_u32(file_bytes, dir_count_offset), 16)
        if dir_count > 4 and data_dir_offset + 5 * 8 <= len(file_bytes):
            security_size = _u32(file_bytes, data_dir_offset + 4 * 8 + 4)
            metrics["authenticode_present"] = security_size > 0

        section_table = optional + size_of_optional
        sections: list[dict] = []
        for index in range(num_sections):
            entry = section_table + index * 40
            if entry + 40 > len(file_bytes):
                break
            name = file_bytes[entry:entry + 8].rstrip(b"\x00").decode("latin-1", errors="ignore")
            raw_size = _u32(file_bytes, entry + 16)
            raw_pointer = _u32(file_bytes, entry + 20)
            section = {
                "name": name,
                "virtual_size": _u32(file_bytes, entry + 8),
                "virtual_address": _u32(file_bytes, entry + 12),
                "raw_size": raw_size,
                "raw_pointer": raw_pointer,
            }
            raw = file_bytes[raw_pointer:raw_pointer + min(raw_size, 2 * 1024 * 1024)]
            entropy = round(_entropy(raw), 4) if raw else 0.0
            section["entropy"] = entropy
            if raw and raw_size:
                metrics["max_section_entropy"] = max(metrics["max_section_entropy"], entropy)
            sections.append(section)
        metrics["sections"] = sections

        if any(section["name"].upper() in PACKER_SECTION_NAMES for section in sections):
            metrics["packer_hints"].append("packer section name")
        if b"UPX!" in file_bytes[: 1024 * 1024]:
            metrics["packer_hints"].append("UPX signature")
        if metrics["max_section_entropy"] >= HIGH_ENTROPY_THRESHOLD:
            metrics["packer_hints"].append("high-entropy section")

        if dir_count > 1 and data_dir_offset + 2 * 8 <= len(file_bytes):
            import_rva = _u32(file_bytes, data_dir_offset + 1 * 8)
            if import_rva:
                descriptor = _rva_to_offset(import_rva, sections)
                if descriptor is not None:
                    for _ in range(MAX_IMPORTS):
                        if descriptor + 20 > len(file_bytes):
                            break
                        name_rva = _u32(file_bytes, descriptor + 12)
                        if name_rva == 0:
                            break
                        name_offset = _rva_to_offset(name_rva, sections)
                        if name_offset is not None:
                            dll = _read_c_string(file_bytes, name_offset)
                            if dll:
                                metrics["imports"].append(dll)
                        descriptor += 20
    except Exception as exc:
        metrics["parse_error"] = type(exc).__name__
    return metrics
