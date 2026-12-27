import random
import struct

from modules.pe_inspector import inspect_pe


def build_pe_fixture():
    pe_offset = 0x80
    optional_size = 0xE0
    dos = bytearray(pe_offset)
    dos[:2] = b"MZ"
    dos[0x3C:0x40] = struct.pack("<I", pe_offset)

    coff = struct.pack("<HHIIIHH", 0x14C, 3, 0, 0, 0, optional_size, 0x102)

    optional = bytearray(optional_size)
    optional[0:2] = struct.pack("<H", 0x10B)
    optional[92:96] = struct.pack("<I", 16)
    data_dirs = 96
    optional[data_dirs + 1 * 8:data_dirs + 1 * 8 + 4] = struct.pack("<I", 0x3000)
    optional[data_dirs + 4 * 8 + 4:data_dirs + 4 * 8 + 8] = struct.pack("<I", 0x100)

    sections = [
        (b".text\x00\x00\x00", 0x200, 0x1000, 0x200, 0x400),
        (b".idata\x00\x00", 0x200, 0x3000, 0x200, 0x600),
        (b"UPX0\x00\x00\x00\x00", 0x400, 0x4000, 0x400, 0x800),
    ]
    table = bytearray()
    for name, vsize, va, raw_size, raw_ptr in sections:
        table += name + struct.pack("<IIII", vsize, va, raw_size, raw_ptr) + bytes(16)

    image = bytearray(0xC00)
    header = bytes(dos) + b"PE\x00\x00" + coff + bytes(optional) + bytes(table)
    image[:len(header)] = header
    image[0x400:0x420] = b"inert text section".ljust(0x20, b"\x00")
    descriptor = struct.pack("<IIIII", 0, 0, 0, 0x3040, 0x3060)
    image[0x600:0x600 + 20] = descriptor
    image[0x614:0x614 + 20] = bytes(20)
    image[0x640:0x640 + 13] = b"KERNEL32.dll\x00"
    rng = random.Random(7)
    image[0x800:0xC00] = bytes(rng.randrange(256) for _ in range(0x400))
    return bytes(image)


def test_pe_inspector_extracts_sections_imports_and_packer_hints():
    metrics = inspect_pe(build_pe_fixture())
    assert metrics["parse_error"] is None
    names = [section["name"] for section in metrics["sections"]]
    assert names == [".text", ".idata", "UPX0"]
    assert "KERNEL32.dll" in metrics["imports"]
    assert metrics["authenticode_present"] is True
    assert metrics["max_section_entropy"] > 7.2
    assert "packer section name" in metrics["packer_hints"]
    assert "high-entropy section" in metrics["packer_hints"]


def test_pe_inspector_does_not_raise_on_malformed_input():
    metrics = inspect_pe(b"MZ" + bytes(100))
    assert metrics["parse_error"] is not None
    assert metrics["sections"] == []
