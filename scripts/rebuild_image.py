"""Rebuild the GA-B85M-D3H (rev 1.0/1.1/1.2) F15 image with the Above-4G patches.

usage: rebuild_image.py <orig_image> <out_image> <pe_mod_dir> <amiboardinfo_mod.efi>

Replaces the PE32 bodies of four DXE modules (PciBus, PciHostBridge, Runtime, AmiBoardInfo)
inside the LZMA-compressed FVMAIN firmware volume, then re-compresses with the same LZMA
parameters the firmware uses (LZMA1, lc=3 lp=0 pb=2, 8 MB dictionary - the exact header the
stock image carries). The Intel descriptor / ME region / NVAR volume / PEI volume / top 128K
are never touched, so the output can still be patched in place by finalize_nbpei.py.

Validation performed before writing anything:
  * every FFS header/data checksum of the nested volume (192 files),
  * a byte-identical self-test of the serializer against the stock nested volume,
  * byte-identical re-parse of the rebuilt nested volume,
  * LZMA round-trip of the new compressed stream,
  * all regions outside FVMAIN_COMPACT unchanged.
"""
import lzma
import struct
import sys
import uuid

FILE_OFF = 0x550048                       # FFS file AE717C2F-1A42-4F2B-8861-78B79CA07E07
FILE_GUID = "ae717c2f-1a42-4f2b-8861-78b79ca07e07"
FV_COMPACT_BASE, FV_COMPACT_END = 0x550000, 0x730000
PEI_FV_BASE = 0x730000
LZMA_FILTERS = [{"id": lzma.FILTER_LZMA1, "preset": 9, "dict_size": 1 << 23, "lc": 3, "lp": 0, "pb": 2}]

TARGETS = ["3c1de39f-d207-408a-aacc-731cfb7f1dd7",           # PciBus
           "8d6756b9-e55e-4d6a-a3a5-5e4d72ddf772",           # PciHostBridge
           "cbc59c4a-383a-41eb-a8ee-4498aea567e4",           # Runtime
           "9f3a0016-ae55-4288-829d-d22fd344c347"]            # AmiBoardInfo
NAMES = {"3c1de39f": "PciBus", "8d6756b9": "PciHostBridge",
         "cbc59c4a": "Runtime", "9f3a0016": "AmiBoardInfo"}


def ffs_header_checksum(hdr):
    """The header checksum byte makes the 24 header bytes (State and Checksum.File zeroed) sum to 0."""
    return (-(sum(hdr) - hdr[0x10] - hdr[0x11] - hdr[0x17])) & 0xFF


def ffs_data_checksum(data):
    return (-sum(data)) & 0xFF


def set_size(hdr, size):
    hdr[0x14], hdr[0x15], hdr[0x16] = size & 0xFF, (size >> 8) & 0xFF, (size >> 16) & 0xFF


def parse_fv(fv):
    """-> (header, files, free_tail). files[i] carries its gap-to-next-file bytes verbatim."""
    assert fv[0x28:0x2C] == b"_FVH", "not an FV"
    fvlen, hdrlen = struct.unpack_from("<Q", fv, 0x20)[0], struct.unpack_from("<H", fv, 0x30)[0]
    assert fvlen == len(fv) and sum(struct.unpack_from("<%dH" % (hdrlen // 2), fv, 0)) & 0xFFFF == 0
    extoff = struct.unpack_from("<H", fv, 0x34)[0]
    off = (extoff + struct.unpack_from("<I", fv, extoff + 16)[0] + 7) & ~7 if extoff else hdrlen
    header, files = fv[:off], []
    while off + 24 <= len(fv) and fv[off] != 0xFF:
        hdr = fv[off:off + 24]
        size = hdr[0x14] | (hdr[0x15] << 8) | (hdr[0x16] << 16)
        nxt = (off + size + 7) & ~7
        files.append(dict(guid=str(uuid.UUID(bytes_le=bytes(hdr[0:16]))), type=hdr[0x12], attrs=hdr[0x13],
                          size=size, hdr=bytes(hdr), body=fv[off + 24:off + size],
                          gap=fv[off + size:nxt], align=1 << ((hdr[0x13] >> 3) & 7)))
        off = nxt
    return header, files, fv[off:]


def serialize_fv(header, files, total_len):
    out = bytearray(header)
    for f in files:
        if (len(out) + 24) % f["align"]:
            raise SystemExit("alignment violation for %s (needs %d)" % (f["guid"], f["align"]))
        out += f["hdr"] + f["body"] + f["gap"]
    if len(out) > total_len:
        raise SystemExit("nested FV overflow: 0x%X > 0x%X" % (len(out), total_len))
    out += b"\xFF" * (total_len - len(out))
    return bytes(out)


def parse_sections(body):
    """Sections start on 4-byte boundaries. The 0..3 zero padding bytes after a section are recorded
    with it (`pad`): the stock image pads sections inside the compression wrapper up to the very end,
    but leaves the last section of a file unpadded."""
    out, off = [], 0
    while off + 4 <= len(body):
        size = body[off] | (body[off + 1] << 8) | (body[off + 2] << 16)
        assert 4 <= size and off + size <= len(body), "bad section header at 0x%X" % off
        pad = (-(off + size)) % 4
        if off + size + pad > len(body):
            assert off + size == len(body), "section at 0x%X overruns the body" % off
            pad = 0
        assert not any(body[off + size:off + size + pad]), "non-zero section padding at 0x%X" % off
        out.append(dict(off=off, size=size, type=body[off + 3], data=body[off:off + size], pad=pad))
        off += size + pad
    assert off == len(body), "sections do not fill the body exactly"
    return out


def emit_sections(secs):
    return b"".join(s["data"] + b"\x00" * s["pad"] for s in secs)


def build_section(stype, payload):
    size = len(payload) + 4
    assert 4 <= size < 0xFFFFFF
    return bytes([size & 0xFF, (size >> 8) & 0xFF, (size >> 16) & 0xFF, stype]) + payload


def rebuilt(old_section, new_data):
    """A section with new content keeps the padding convention of the old one."""
    return dict(type=old_section["type"], data=new_data, pad=(-len(new_data)) % 4 if old_section["pad"] else 0)


def replace_pe32(file_body, new_pe32):
    """Replace the PE32 section inside the type-0x01 (compression NONE) wrapper of an FFS body."""
    secs = parse_sections(file_body)
    wrappers = [t for t in secs if t["type"] == 0x01]
    assert len(wrappers) == 1, "expected exactly one compression wrapper section"
    s = wrappers[0]
    assert s["data"][8] == 0 and struct.unpack_from("<I", s["data"], 4)[0] == len(s["data"]) - 9, \
        "module wrapper is not an uncompressed compression section"
    inner_secs = parse_sections(s["data"][9:])
    assert sum(1 for t in inner_secs if t["type"] == 0x10) == 1, "expected exactly one PE32 section"
    new_inner = emit_sections([rebuilt(t, build_section(0x10, new_pe32)) if t["type"] == 0x10 else t
                               for t in inner_secs])
    new_s = rebuilt(s, build_section(0x01, struct.pack("<I", len(new_inner)) + b"\x00" + new_inner))
    return emit_sections([new_s if t is s else t for t in secs])


def main():
    orig_path, out_path, pe_mod_dir, ami_path = sys.argv[1:5]
    orig = open(orig_path, "rb").read()
    assert len(orig) == 0x800000, "not an 8 MB SPI image"

    # ---- outer FFS file, its compression section, and the LZMA payload ----------------------------
    hdr = orig[FILE_OFF:FILE_OFF + 24]
    assert str(uuid.UUID(bytes_le=bytes(hdr[0:16]))) == FILE_GUID, "FV_MAIN_NESTED file not at 0x550048"
    assert hdr[0x12] == 0x0B and hdr[0x13] == 0x40, "unexpected file type/attributes"
    assert ffs_header_checksum(hdr) == hdr[0x10], "outer header checksum"
    fsize = hdr[0x14] | (hdr[0x15] << 8) | (hdr[0x16] << 16)
    body = orig[FILE_OFF + 24:FILE_OFF + fsize]
    assert (sum(body) + hdr[0x11]) & 0xFF == 0, "outer data checksum"
    secs = parse_sections(body)
    assert len(secs) == 1 and secs[0]["type"] == 0x01, "expected a single compression section"
    sec = secs[0]["data"]
    unc_len, comp_type = struct.unpack_from("<I", sec, 4)[0], sec[8]
    assert comp_type == 0x02, "outer section is not LZMA"
    payload = sec[9:]
    assert payload[:5] == bytes([0x5D]) + struct.pack("<I", 1 << 23), "unexpected LZMA properties"
    dec = lzma.decompress(payload[13:], format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    assert len(dec) == unc_len, (hex(len(dec)), hex(unc_len))

    # ---- decompressed stream = volume image section + trailing section ----------------------------
    vis_size = dec[0] | (dec[1] << 8) | (dec[2] << 16)   # includes the 4-byte section header
    assert dec[3] == 0x17, "first section is not a firmware volume image"
    fv = dec[4:vis_size]
    trailing = dec[vis_size:]
    assert len(fv) + 4 + len(trailing) == unc_len, "unexpected stream layout"

    # ---- nested volume: validate, then self-test the serializer on the stock content ---------------
    header, files, free = parse_fv(fv)
    assert len(files) == 192, len(files)
    assert all(b == 0xFF for b in free), "nested FV free space not erased"
    for f in files:
        assert ffs_header_checksum(f["hdr"]) == f["hdr"][0x10], "FFS header checksum " + f["guid"]
        if f["hdr"][0x13] & 0x40:
            assert (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0, "FFS data checksum " + f["guid"]
    assert max(f["align"] for f in files) <= 128, "unexpected alignment requirement"
    assert serialize_fv(header, files, len(fv)) == fv, "serializer self-test failed on stock content"

    # ---- identity self-test: re-inserting each stock PE32 must reproduce the file body verbatim ------
    def stock_pe32(f):
        s = [t for t in parse_sections(f["body"]) if t["type"] == 0x01]
        assert len(s) == 1
        return [t for t in parse_sections(s[0]["data"][9:]) if t["type"] == 0x10][0]["data"][4:]

    targets = [f for f in files if f["guid"] in TARGETS]
    assert len(targets) == 4, "expected the four target modules, found %d" % len(targets)
    for f in targets:
        assert replace_pe32(f["body"], stock_pe32(f)) == f["body"], "PE32 identity self-test failed on " + f["guid"]
    print("   serializer self-test passed (nested volume byte-identical; 4 module bodies reproduced exactly)")

    # ---- replace the four PE32 bodies ---------------------------------------------------------------
    for f in targets:
        g = f["guid"]
        src = ami_path if g.startswith("9f3a0016") else "%s\\%s.efi" % (pe_mod_dir, g)
        old_size = f["size"]
        f["body"] = replace_pe32(f["body"], open(src, "rb").read())
        assert (len(f["body"]) - (old_size - 24)) % 8 == 0, "size change would shift later files off 8 bytes"
        h = bytearray(f["hdr"])
        set_size(h, 24 + len(f["body"]))
        if h[0x13] & 0x40:
            h[0x11] = ffs_data_checksum(f["body"])
        h[0x10] = ffs_header_checksum(bytes(h))
        f["hdr"], f["size"] = bytes(h), 24 + len(f["body"])
        assert ffs_header_checksum(f["hdr"]) == f["hdr"][0x10]
        assert (h[0x13] & 0x40) == 0 or (sum(f["body"]) + h[0x11]) & 0xFF == 0
        print("   %-14s file size 0x%X -> 0x%X" % (NAMES[g[:8]], old_size, f["size"]))
    new_fv = serialize_fv(header, files, len(fv))
    h2, f2, free2 = parse_fv(new_fv)                    # re-parse: throws on any inconsistency
    assert len(f2) == len(files) and all(b == 0xFF for b in free2)
    assert h2 == header and [(x["guid"], x["hdr"], x["gap"]) for x in f2] == [(x["guid"], x["hdr"], x["gap"]) for x in files]

    # ---- rebuild the compressed stream and the outer FFS file --------------------------------------
    new_dec = build_section(0x17, new_fv) + trailing
    assert len(new_dec) == unc_len, "decompressed size changed"
    raw = lzma.compress(new_dec, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS)
    assert lzma.decompress(raw, format=lzma.FORMAT_RAW, filters=LZMA_FILTERS) == new_dec, "LZMA round-trip"
    new_payload = bytes([0x5D]) + struct.pack("<I", 1 << 23) + struct.pack("<Q", len(new_dec)) + raw
    new_sec = build_section(0x01, struct.pack("<I", len(new_dec)) + b"\x02" + new_payload)
    new_hdr = bytearray(hdr)
    set_size(new_hdr, 24 + len(new_sec))
    new_hdr[0x11] = ffs_data_checksum(new_sec)
    new_hdr[0x10] = ffs_header_checksum(bytes(new_hdr))
    assert (sum(new_sec) + new_hdr[0x11]) & 0xFF == 0 and ffs_header_checksum(bytes(new_hdr)) == new_hdr[0x10]
    new_file = bytes(new_hdr) + new_sec

    # ---- write back into FVMAIN_COMPACT ----------------------------------------------------------
    # Stock layout: [FV header][FV_MAIN_NESTED][<=7 x 0xFF][pad file][more files...][free space 0xFF].
    # Everything after the pad file (microcode raw file, PEIMs, ...) is kept byte for byte; only the
    # pad file is resized so that those files keep their offset modulo 4096 (every alignment property
    # they had relative to the memory-mapped volume still holds).
    pad_end = (FILE_OFF + fsize + 7) & ~7                    # start of the stock pad file
    assert all(b == 0xFF for b in orig[FILE_OFF + fsize:pad_end]), "original gap bytes are not erased"
    pad_hdr = bytearray(orig[pad_end:pad_end + 24])
    assert pad_hdr[0x12] == 0xF0 and ffs_header_checksum(bytes(pad_hdr)) == pad_hdr[0x10], "expected a pad file after FV_MAIN_NESTED"
    pad_size = pad_hdr[0x14] | (pad_hdr[0x15] << 8) | (pad_hdr[0x16] << 16)
    rest_start = pad_end + pad_size                          # first real file after the pad file
    content_end = max(i for i in range(FV_COMPACT_BASE, FV_COMPACT_END) if orig[i] != 0xFF) + 1
    rest = orig[rest_start:content_end]
    assert orig[content_end:FV_COMPACT_END] == b"\xFF" * (FV_COMPACT_END - content_end)

    new_end = FILE_OFF + len(new_file)
    pad_start = (new_end + 7) & ~7
    new_pad_size = (rest_start - pad_start) % 0x1000
    if new_pad_size < 24:
        new_pad_size += 0x1000
    assert new_pad_size % 8 == 0 and new_pad_size >= 24
    set_size(pad_hdr, new_pad_size)
    pad_hdr[0x10] = ffs_header_checksum(bytes(pad_hdr))
    assert ffs_header_checksum(bytes(pad_hdr)) == pad_hdr[0x10]
    new_rest_start = pad_start + new_pad_size
    assert new_rest_start % 0x1000 == rest_start % 0x1000, "files after the pad file lost their page offset"
    assert new_rest_start + len(rest) <= FV_COMPACT_END, "not enough room in FVMAIN_COMPACT"

    img = bytearray(orig)
    img[FILE_OFF:FV_COMPACT_END] = b"\xFF" * (FV_COMPACT_END - FILE_OFF)
    img[FILE_OFF:new_end] = new_file
    img[pad_start:pad_start + 24] = pad_hdr
    img[new_rest_start:new_rest_start + len(rest)] = rest
    assert bytes(img[:FV_COMPACT_BASE]) == orig[:FV_COMPACT_BASE]
    assert bytes(img[PEI_FV_BASE:]) == orig[PEI_FV_BASE:]
    assert all(b == 0xFF for b in img[new_rest_start + len(rest):FV_COMPACT_END])
    with open(out_path, "wb") as fh:
        fh.write(img)
    print("   outer pad file 0x%X -> 0x%X bytes; %d bytes of files after it kept verbatim "
          "(page offset 0x%03X preserved); free space left 0x%X"
          % (pad_size, new_pad_size, len(rest), rest_start % 0x1000, FV_COMPACT_END - new_rest_start - len(rest)))
    print("outer file 0x%X -> 0x%X bytes (+0x%X); LZMA payload %d -> %d bytes"
          % (fsize, len(new_file), len(new_file) - fsize, len(payload), len(new_payload)))


if __name__ == "__main__":
    main()
