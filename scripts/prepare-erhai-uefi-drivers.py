#!/usr/bin/env python3
"""Recreate the Erhai DXE input directory from local vendor firmware and Pagani wrappers."""

import argparse
import hashlib
import json
import lzma
from pathlib import Path
import shutil
import struct
import tempfile
import uuid


STOCK_SHA256 = "ca72c899177c54a6fa2876d65c9881ba1cbb4ef3dd3afcd584e33ec1194e2dac"
DRIVER_MAP = Path(__file__).with_name("erhai-uefi-drivers.json")


def firmware_volume(data):
    if not data.startswith(b"\x7fELF\x02\x01"):
        raise ValueError("Expected the stock ELF64 uefi image")
    header_offset, = struct.unpack_from("<Q", data, 32)
    entry_size, entries = struct.unpack_from("<HH", data, 54)
    for index in range(entries):
        offset = header_offset + index * entry_size
        kind, _, file_offset, address, _, size = struct.unpack_from("<IIQQQQ", data, offset)
        if (kind, address, size) == (1, 0xa7000000, 0x2a8000):
            volume = data[file_offset:file_offset + size]
            if len(volume) == size and volume[40:44] == b"_FVH":
                return volume
    raise ValueError("Expected the stock firmware volume at 0xa7000000")


def _u24(data):
    return data[0] | (data[1] << 8) | (data[2] << 16)


def _align(value, alignment):
    return (value + alignment - 1) & ~(alignment - 1)


LZMA_GUID = uuid.UUID("ee4e5898-3914-4259-9d6e-dc7bd79403cf")


def _collect_sections(data, found, start=0):
    p = start
    while p + 4 <= len(data):
        size = _u24(data[p:p+3])
        kind = data[p+3]
        header = 4
        if size == 0xffffff:
            size = struct.unpack_from("<I", data, p+4)[0]
            header = 8
        if p + size > len(data):
            break
        section = data[p:size]
        body = section[header:size]
        if kind == 0x10 and body[:2] == b"MZ":
            found[hashlib.sha256(body).hexdigest()] = body
        elif kind == 0x02 and len(section) >= 24:
            guid = uuid.UUID(bytes_le=section[4:20])
            data_offset = struct.unpack_from("<H", section, 20)[0]
            if guid == LZMA_GUID:
                try:
                    raw = section[data_offset:size]
                    props = raw[0]
                    dictionary_size = int.from_bytes(raw[1:5], "little")
                    filters = [{"id": lzma.FILTER_LZMA1,
                                "dict_size": dictionary_size,
                                "lc": props % 9,
                                "lp": (props // 9) % 5,
                                "pb": props // 45}]
                    decompressed = lzma.LZMADecompressor(
                        format=lzma.FORMAT_RAW, filters=filters).decompress(raw[13:])
                    idx = decompressed.find(b"_FVH")
                    if idx >= 40:
                        _collect_volume(decompressed[idx-40:], found)
                    else:
                        _collect_sections(decompressed, found)
                except Exception:
                    pass
        elif kind == 0x17:
            _collect_volume(body, found)
        else:
            _collect_sections(section, found)
        p = _align(p + size, 4)


def _collect_volume(volume, found):
    if len(volume) < 56 or volume[40:44] != b"_FVH":
        return
    p = _align(struct.unpack_from("<H", volume, 48)[0], 8)
    while p + 24 <= len(volume):
        size = _u24(volume[p+20:p+23])
        header = 24
        if volume[p+19] & 0x01:
            size = struct.unpack_from("<Q", volume, p+24)[0]
            header = 32
        if size < header or p + size > len(volume):
            break
        _collect_sections(volume[p:p+size], found, header)
        p = _align(p + size, 8)


def extract_pinned_drivers(data, required_hashes):
    found = {}
    _collect_volume(firmware_volume(data), found)
    return {digest: found[digest] for digest in required_hashes if digest in found}


def prepare(stock, pagani, output, driver_map=None, stock_sha256=None):
    data = stock.read_bytes()
    expected_sha = stock_sha256 or STOCK_SHA256
    if hashlib.sha256(data).hexdigest() != expected_sha:
        raise ValueError("Stock uefi image differs from the verified input")
    mapping_path = driver_map or DRIVER_MAP
    mapping = json.loads(mapping_path.read_text(encoding="utf-8"))
    images = extract_pinned_drivers(data, {entry["sha256"] for entry in mapping.values()})
    for relative, entry in mapping.items():
        if not (pagani / relative).is_file():
            raise ValueError(f"Missing Pagani template path: {relative}")
        if entry["sha256"] not in images:
            raise ValueError(f"Missing verified stock module: {entry['name']}")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".erhai-dxe-", dir=output.parent) as folder:
        stage = Path(folder) / "drivers"
        shutil.copytree(pagani, stage)
        for relative, entry in mapping.items():
            (stage / relative).write_bytes(images[entry["sha256"]])
        if output.exists():
            raise FileExistsError(output)
        stage.rename(output)
    print(f"{output}: prepared {len(mapping)} stock DXE modules")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stock-uefi", type=Path, required=True)
    parser.add_argument("--pagani-binaries", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True, help="new Binaries/erhai directory")
    parser.add_argument("--driver-map", type=Path, default=None,
                        help="DXE GUID/hash map (default: pinned C.34 map)")
    parser.add_argument("--stock-sha256", default=None,
                        help="SHA-256 of the stock uefi image (default: pinned C.34 hash)")
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists")
    try:
        prepare(args.stock_uefi, args.pagani_binaries, args.output,
                args.driver_map, args.stock_sha256)
    except (ImportError, OSError, ValueError, struct.error) as error:
        parser.exit(1, f"prepare-erhai-uefi-drivers: {error}\n")


if __name__ == "__main__":
    main()
