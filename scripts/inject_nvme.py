"""Add DXE drivers (NVMe support) to the nested DXE volume of a GA-B85M-D3H (rev 1.0/1.1/1.2) F15 image.

usage: inject_nvme.py <in_image> <out_image> <donor_file_dir> [<donor_file_dir> ...]

<in_image>        an 8 MB full SPI image based on the official F15 (stock or the Above-4G mod).
<donor_file_dir>  a UEFIExtract file folder (header.bin / body.bin) of a DXE driver taken from
                  another Gigabyte F15-era firmware (GA-Z97X-UD5H F10 "Nvme", FFS GUID
                  634E8DB5-C432-43BE-A653-9CA2922CC458, which carries no dependency section). Its FFS
                  GUID, PE32 body and UI name are copied; the file is rebuilt in the layout the
                  F15 modules themselves use:
                      FFS DXE driver, CHECKSUM attribute, state 0xF8
                      [DXE dependency section]  compression-NONE section [ PE32 ] [ UI ]
                  Only the UEFI driver is taken. The donor's companion modules are deliberately NOT
                  injected: NVMEINT13 (legacy INT13 boot) calls into CSMCORE, which differs a lot
                  between the two firmwares, and NvmeSmm is an SMM module.

The nested DXE volume (FV_MAIN_NESTED, LZMA-compressed inside FVMAIN_COMPACT) has only 0xE30 bytes
free, so the volume is grown: the new files go where the free space began and the volume is extended
in 4 KB steps (its block map is N x 4 KB), then FvLength, the block map and the header checksum are
updated. This is what UEFITool does when a file is inserted into a full volume of a compressed
section. The outer file is re-compressed with the firmware's own LZMA parameters and written back so
that every file behind it keeps its offset modulo 4096 (as rebuild_image.py does).

Validation performed before writing anything:
  * the outer file and the nested volume parse, every existing FFS checksum is valid,
  * the serializer reproduces the existing nested volume byte for byte,
  * the first files of the new volume are byte-identical to the old ones,
  * LZMA round-trip of the new compressed stream,
  * everything outside FVMAIN_COMPACT unchanged.

EXPERIMENTAL: never executed on real hardware.
"""
import lzma
import struct
import sys
import uuid
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rebuild_image as rb  # noqa: E402

BLOCK = 0x1000                 # nested volume block size (its block map is N x 4 KB)
TAIL_FREE = 0x1000             # leave at least this much free space at the end of the grown volume


def load_nested(img):
    """-> (outer ffs header, compression section, volume image bytes, trailing bytes)"""
    hdr = img[rb.FILE_OFF:rb.FILE_OFF + 24]
    assert str(uuid.UUID(bytes_le=bytes(hdr[0:16]))) == rb.FILE_GUID, "FV_MAIN_NESTED file not at 0x%X" % rb.FILE_OFF
    assert hdr[0x12] == 0x0B and hdr[0x13] == 0x40, "unexpected file type/attributes"
    assert rb.ffs_header_checksum(hdr) == hdr[0x10], "outer header checksum"
    fsize = hdr[0x14] | (hdr[0x15] << 8) | (hdr[0x16] << 16)
    body = img[rb.FILE_OFF + 24:rb.FILE_OFF + fsize]
    assert (sum(body) + hdr[0x11]) & 0xFF == 0, "outer data checksum"
    secs = rb.parse_sections(body)
    assert len(secs) == 1 and secs[0]["type"] == 0x01, "expected a single compression section"
    sec = secs[0]["data"]
    assert struct.unpack_from("<I", sec, 4)[0] and sec[8] == 0x02, "outer section is not LZMA"
    payload = sec[9:]
    assert payload[:5] == bytes([0x5D]) + struct.pack("<I", 1 << 23), "unexpected LZMA properties"
    dec = lzma.decompress(payload[13:], format=lzma.FORMAT_RAW, filters=rb.LZMA_FILTERS)
    assert len(dec) == struct.unpack_from("<I", sec, 4)[0] == struct.unpack_from("<Q", payload, 5)[0]
    vis = dec[0] | (dec[1] << 8) | (dec[2] << 16)
    assert dec[3] == 0x17 and vis % 4 == 0, "first section is not an aligned firmware volume image"
    return bytes(hdr), dec[4:vis], dec[vis:]


def fv_grow(fv, new_len):
    """Extend the volume header to new_len (multiple of BLOCK): FvLength, block map, header checksum."""
    hdr = bytearray(fv[:struct.unpack_from("<H", fv, 0x30)[0]])
    old_len = struct.unpack_from("<Q", hdr, 0x20)[0]
    assert new_len > old_len and new_len % BLOCK == 0
    struct.pack_into("<Q", hdr, 0x20, new_len)
    n, size = struct.unpack_from("<II", hdr, 0x38)
    assert size == BLOCK and n * BLOCK == old_len, "unexpected block map"
    struct.pack_into("<I", hdr, 0x38, new_len // BLOCK)
    struct.pack_into("<H", hdr, 0x32, 0)
    words = sum(struct.unpack_from("<%dH" % (len(hdr) // 2), hdr, 0)) & 0xFFFF
    assert len(hdr) % 2 == 0
    struct.pack_into("<H", hdr, 0x32, (0x10000 - words) & 0xFFFF)
    assert sum(struct.unpack_from("<%dH" % (len(hdr) // 2), hdr, 0)) & 0xFFFF == 0, "FV header checksum"
    return bytes(hdr)


def make_section(stype, payload, pad=True):
    s = rb.build_section(stype, payload)
    return s + b"\x00" * ((-len(s)) % 4 if pad else 0)


def lzma_raw(payload):
    """LZMA-alone stream: 1 byte properties, 4 bytes dictionary size, 8 bytes uncompressed size."""
    lc, lp, pb = payload[0] % 9, (payload[0] // 9) % 5, (payload[0] // 9) // 5
    out = lzma.decompress(payload[13:], format=lzma.FORMAT_RAW,
                          filters=[{"id": lzma.FILTER_LZMA1, "dict_size": struct.unpack_from("<I", payload, 1)[0],
                                    "lc": lc, "lp": lp, "pb": pb}])
    assert len(out) == struct.unpack_from("<Q", payload, 5)[0], "LZMA uncompressed size mismatch"
    return out


def unwrap(section):
    """Content of a compression section: type NONE, standard LZMA, or GUID-defined (AMI / Intel LZMA)."""
    d = section["data"][4:]
    if section["type"] == 0x01:
        if d[4] == 0:                                          # EFI_COMPRESSION_NONE: length(4) type(1) data
            assert struct.unpack_from("<I", d, 0)[0] == len(d) - 5
            return d[5:]
        assert d[4] == 2, "unsupported compression type %d" % d[4]
        return lzma_raw(d[5:])                                 # EFI_COMPRESSION_LZMA: the stream follows the header
    guid = str(uuid.UUID(bytes_le=bytes(d[4:20])))
    assert guid in ("97e409e6-4cc1-11d9-81f6-000000000000", "ee4e5898-3914-4259-9d6e-dc7bd79403cf"), \
        "unsupported GUID-defined section " + guid
    return lzma_raw(d[struct.unpack_from("<H", d, 16)[0]:])   # common header(4) guid(16) data offset(2) attributes(2)


def build_ffs(donor_dir, present):
    """Rebuild a donor DXE driver file in the F15 layout."""
    dhdr = open(os.path.join(donor_dir, "header.bin"), "rb").read()
    dbody = open(os.path.join(donor_dir, "body.bin"), "rb").read()
    guid = bytes(dhdr[0:16])
    assert dhdr[0x12] == 0x07, "donor file is not a DXE driver"
    assert str(uuid.UUID(bytes_le=guid)) not in present, "a file with GUID %s already exists" % uuid.UUID(bytes_le=bytes(guid))
    depex, pe32, name = None, None, None
    for s in rb.parse_sections(dbody):
        d = s["data"][4:]
        if s["type"] == 0x13:
            depex = d
        elif s["type"] in (0x01, 0x02):
            inner_data = unwrap(s)
            for t in rb.parse_sections(inner_data):
                if t["type"] == 0x10:
                    pe32 = t["data"][4:]
                elif t["type"] == 0x15:
                    name = t["data"][4:]
                elif t["type"] in (0x02, 0x14, 0x18):
                    pass                                  # AMI freeform section (the driver's HII form package) / version: not carried over
                else:
                    raise SystemExit("unexpected inner section type 0x%02X in %s" % (t["type"], donor_dir))
        elif s["type"] in (0x15, 0x14, 0x18):
            continue                                      # UI / version / freeform: rebuilt or dropped
        else:
            raise SystemExit("unexpected donor section type 0x%02X" % s["type"])
    assert pe32 is not None and name is not None, "donor file lacks a PE32 or UI section"
    assert pe32[:2] == b"MZ" and struct.unpack_from("<H", pe32, struct.unpack_from("<I", pe32, 0x3C)[0] + 4)[0] == 0x8664
    inner = make_section(0x10, pe32) + make_section(0x15, name)
    wrapper = rb.build_section(0x01, struct.pack("<I", len(inner)) + b"\x00" + inner)
    body = (make_section(0x13, depex) if depex else b"") + wrapper
    hdr = bytearray(guid + b"\x00\x00" + bytes([0x07, 0x40, 0, 0, 0, 0xF8]))
    rb.set_size(hdr, 24 + len(body))
    hdr[0x11] = rb.ffs_data_checksum(body)
    hdr[0x10] = rb.ffs_header_checksum(bytes(hdr))
    assert rb.ffs_header_checksum(bytes(hdr)) == hdr[0x10] and (sum(body) + hdr[0x11]) & 0xFF == 0
    info = dict(guid=str(uuid.UUID(bytes_le=guid)), name=name.decode("utf-16-le").rstrip("\0"), depex=depex,
                pe32=pe32, file=bytes(hdr) + body)
    return info


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    in_path, out_path, donors = sys.argv[1], sys.argv[2], sys.argv[3:]
    assert donors, __doc__
    src = open(in_path, "rb").read()
    assert len(src) == 0x800000, "not an 8 MB SPI image"

    ohdr, fv, trailing = load_nested(src)
    header, files, free = rb.parse_fv(fv)
    assert all(b == 0xFF for b in free) and len(free) >= 0x400, "nested FV free space not erased"
    for f in files:
        assert rb.ffs_header_checksum(f["hdr"]) == f["hdr"][0x10], "FFS header checksum " + f["guid"]
        if f["hdr"][0x13] & 0x40:
            assert (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0, "FFS data checksum " + f["guid"]
    assert rb.serialize_fv(header, files, len(fv)) == fv, "serializer self-test failed on the existing nested volume"
    present = {f["guid"] for f in files}
    print("input nested volume: 0x%X bytes, %d files, used 0x%X, free 0x%X" % (len(fv), len(files), len(fv) - len(free), len(free)))

    new = [build_ffs(d, present) for d in donors]
    added = bytearray()
    for n in new:
        added += n["file"] + b"\xFF" * ((-len(n["file"])) % 8)
        print("new file %s  '%s'  0x%X bytes  (PE32 %d bytes%s)" % (n["guid"], n["name"], len(n["file"]), len(n["pe32"]),
              ", with dependency section" if n["depex"] else ""))

    used = len(fv) - len(free)
    assert used % 8 == 0
    new_len = -(-(used + len(added) + TAIL_FREE) // BLOCK) * BLOCK
    new_fv = fv_grow(fv, new_len) + fv[len(header):used] + bytes(added) + b"\xFF" * (new_len - used - len(added))
    assert len(new_fv) == new_len
    h2, f2, free2 = rb.parse_fv(new_fv)
    assert len(f2) == len(files) + len(new) and all(b == 0xFF for b in free2)
    assert [(f["hdr"], f["body"], f["gap"]) for f in f2[:len(files)]] == [(f["hdr"], f["body"], f["gap"]) for f in files], \
        "existing files changed"
    for f, n in zip(f2[len(files):], new):
        assert f["hdr"] + f["body"] == n["file"] and rb.ffs_header_checksum(f["hdr"]) == f["hdr"][0x10]
        assert (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0
    old_hdr_words = struct.unpack_from("<%dH" % (len(header) // 2), header, 0)
    new_hdr_words = struct.unpack_from("<%dH" % (len(header) // 2), h2, 0)
    changed = [i * 2 for i, (a, b) in enumerate(zip(old_hdr_words, new_hdr_words)) if a != b]
    assert h2[:0x20] == header[:0x20] and h2[0x28:0x32] == header[0x28:0x32] and h2[0x3C:] == header[0x3C:] and h2[0x30:0x32] == header[0x30:0x32]
    print("nested volume grown 0x%X -> 0x%X (+%d bytes); header fields changed at %s; free left 0x%X"
          % (len(fv), new_len, new_len - len(fv), [hex(c) for c in changed], len(free2)))

    new_dec = rb.build_section(0x17, new_fv) + trailing
    raw = lzma.compress(new_dec, format=lzma.FORMAT_RAW, filters=rb.LZMA_FILTERS)
    assert lzma.decompress(raw, format=lzma.FORMAT_RAW, filters=rb.LZMA_FILTERS) == new_dec, "LZMA round-trip"
    payload = bytes([0x5D]) + struct.pack("<I", 1 << 23) + struct.pack("<Q", len(new_dec)) + raw
    new_sec = rb.build_section(0x01, struct.pack("<I", len(new_dec)) + b"\x02" + payload)
    nh = bytearray(ohdr)
    rb.set_size(nh, 24 + len(new_sec))
    nh[0x11] = rb.ffs_data_checksum(new_sec)
    nh[0x10] = rb.ffs_header_checksum(bytes(nh))
    assert (sum(new_sec) + nh[0x11]) & 0xFF == 0 and rb.ffs_header_checksum(bytes(nh)) == nh[0x10]
    new_file = bytes(nh) + new_sec

    # ---- write back into FVMAIN_COMPACT (same layout rules as rebuild_image.py) --------------------
    old_fsize = ohdr[0x14] | (ohdr[0x15] << 8) | (ohdr[0x16] << 16)
    pad_end = (rb.FILE_OFF + old_fsize + 7) & ~7
    assert all(b == 0xFF for b in src[rb.FILE_OFF + old_fsize:pad_end]), "original gap bytes are not erased"
    pad_hdr = bytearray(src[pad_end:pad_end + 24])
    assert pad_hdr[0x12] == 0xF0 and rb.ffs_header_checksum(bytes(pad_hdr)) == pad_hdr[0x10], "expected a pad file after FV_MAIN_NESTED"
    pad_size = pad_hdr[0x14] | (pad_hdr[0x15] << 8) | (pad_hdr[0x16] << 16)
    rest_start = pad_end + pad_size
    content_end = max(i for i in range(rb.FV_COMPACT_BASE, rb.FV_COMPACT_END) if src[i] != 0xFF) + 1
    rest = src[rest_start:content_end]
    assert src[content_end:rb.FV_COMPACT_END] == b"\xFF" * (rb.FV_COMPACT_END - content_end)

    new_end = rb.FILE_OFF + len(new_file)
    pad_start = (new_end + 7) & ~7
    new_pad_size = (rest_start - pad_start) % BLOCK
    if new_pad_size < 24:
        new_pad_size += BLOCK
    assert new_pad_size % 8 == 0 and new_pad_size >= 24
    rb.set_size(pad_hdr, new_pad_size)
    pad_hdr[0x10] = rb.ffs_header_checksum(bytes(pad_hdr))
    assert rb.ffs_header_checksum(bytes(pad_hdr)) == pad_hdr[0x10]
    new_rest_start = pad_start + new_pad_size
    assert new_rest_start % BLOCK == rest_start % BLOCK, "files after the pad file lost their page offset"
    assert new_rest_start + len(rest) <= rb.FV_COMPACT_END, "not enough room in FVMAIN_COMPACT"

    img = bytearray(src)
    img[rb.FILE_OFF:rb.FV_COMPACT_END] = b"\xFF" * (rb.FV_COMPACT_END - rb.FILE_OFF)
    img[rb.FILE_OFF:new_end] = new_file
    img[pad_start:pad_start + 24] = pad_hdr
    img[new_rest_start:new_rest_start + len(rest)] = rest
    assert bytes(img[:rb.FILE_OFF]) == src[:rb.FILE_OFF] and bytes(img[rb.FV_COMPACT_END:]) == src[rb.FV_COMPACT_END:]
    assert all(b == 0xFF for b in img[new_rest_start + len(rest):rb.FV_COMPACT_END])
    assert load_nested(bytes(img))[1] == new_fv, "read-back of the written image differs"
    with open(out_path, "wb") as fh:
        fh.write(img)
    print("outer pad file 0x%X -> 0x%X bytes; %d bytes of files after it kept verbatim (page offset 0x%03X preserved); "
          "free space left 0x%X" % (pad_size, new_pad_size, len(rest), rest_start % BLOCK, rb.FV_COMPACT_END - new_rest_start - len(rest)))
    print("outer file 0x%X -> 0x%X bytes (+0x%X); LZMA payload %d -> %d bytes; decompressed 0x%X -> 0x%X"
          % (old_fsize, len(new_file), len(new_file) - old_fsize, old_fsize - 24 - 13, len(payload), len(fv) + 4 + len(trailing), len(new_dec)))


if __name__ == "__main__":
    main()
