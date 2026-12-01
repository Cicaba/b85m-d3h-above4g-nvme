"""Parse a firmware volume's FFS chain and compare two versions file by file.

usage: compare_fv.py <orig_fv.bin> <mod_fv.bin> [label]
This is an independent FFS parser (not UEFITool): it walks every file, verifies the FV header
checksum, each file's header checksum and data checksum, records each file's alignment
requirement, and reports the differences between the two volumes.
"""
import hashlib
import struct
import sys
import uuid

NAMES = {0x01: "raw", 0x02: "freeform", 0x03: "SEC core", 0x04: "PEI core", 0x05: "PEIM",
         0x06: "combined PEIM+DXE", 0x07: "DXE driver", 0x08: "application", 0x09: "SMM", 0x0A: "FV image",
         0x0B: "combined SMM+DXE", 0x0C: "SMM core", 0xF0: "pad"}


def parse(fv):
    zero, fsguid, fvlen, sig, attr, hdrlen, csum, extoff, _rsv, rev = struct.unpack_from("<16s16sQ4sIHHHBB", fv, 0)
    assert sig == b"_FVH"
    assert fvlen == len(fv), (hex(fvlen), hex(len(fv)))
    assert sum(struct.unpack_from("<%dH" % (hdrlen // 2), fv, 0)) & 0xFFFF == 0, "FV header checksum"
    files, off = [], hdrlen
    if extoff:  # extended header lives inside the first file
        files.append(dict(kind="ext-header", offset=off, guid=str(uuid.UUID(bytes_le=fv[extoff:extoff + 16]))))
        ext_size = struct.unpack_from("<I", fv, extoff + 16)[0]
        off = (extoff + ext_size + 7) & ~7
    while off + 24 <= fvlen and fv[off] != 0xFF:
        g = fv[off:off + 16]
        hck, fck, ftype, fattr = fv[off + 16], fv[off + 17], fv[off + 18], fv[off + 19]
        size = fv[off + 20] | (fv[off + 21] << 8) | (fv[off + 22] << 16)
        state = fv[off + 23]
        hdr = fv[off:off + 24]
        hdr_ok = (sum(hdr) - hck - fck - state + hck) & 0xFF == 0
        data = fv[off + 24:off + size]
        data_ok = ((sum(data) + fck) & 0xFF == 0) if (fattr & 0x40) else (fck == 0xAA)
        align = 1 << ((fattr >> 3) & 7)
        if fattr & 0x80:
            align <<= 8
        files.append(dict(kind=NAMES.get(ftype, hex(ftype)), offset=off, size=size, guid=str(uuid.UUID(bytes_le=g)),
                          hdr_ok=hdr_ok, data_ok=data_ok, align=align, data_aligned=((off + 24) % align == 0),
                          sha=hashlib.sha256(fv[off:off + size]).hexdigest()[:16]))
        off = (off + size + 7) & ~7
    tail = fv[off:]
    return dict(guid=str(uuid.UUID(bytes_le=fsguid)), len=fvlen, attr=attr, hdrlen=hdrlen, rev=rev, files=files,
                free_at=off, free_all_ff=all(x == 0xFF for x in tail))


def main():
    a, b = parse(open(sys.argv[1], "rb").read()), parse(open(sys.argv[2], "rb").read())
    print("FV orig: guid %s len 0x%X attr 0x%X hdr 0x%X rev %d | %d files, free from 0x%X (all 0xFF: %s)"
          % (a["guid"], a["len"], a["attr"], a["hdrlen"], a["rev"], len(a["files"]), a["free_at"], a["free_all_ff"]))
    print("FV mod : guid %s len 0x%X attr 0x%X hdr 0x%X rev %d | %d files, free from 0x%X (all 0xFF: %s)"
          % (b["guid"], b["len"], b["attr"], b["hdrlen"], b["rev"], len(b["files"]), b["free_at"], b["free_all_ff"]))
    bad = [(w, f) for w, v in (("orig", a), ("mod", b)) for f in v["files"] if f["kind"] not in ("pad", "ext-header") and not (f["hdr_ok"] and f["data_ok"])]
    for w, f in bad:
        print("  CHECKSUM PROBLEM in %s: %s %s hdr_ok=%s data_ok=%s" % (w, f["kind"], f["guid"], f["hdr_ok"], f["data_ok"]))
    if a["free_all_ff"] is False or b["free_all_ff"] is False:
        print("  WARNING: free space is not erased (0xFF) in", "orig" if not a["free_all_ff"] else "mod")
    ka = [f for f in a["files"] if f["kind"] != "pad"]
    kb = [f for f in b["files"] if f["kind"] != "pad"]
    same_order = [(f["kind"], f["guid"]) for f in ka] == [(f["kind"], f["guid"]) for f in kb]
    print("same non-pad files in the same order:", same_order)
    changed = 0
    for x, y in zip(ka, kb):
        if x["sha"] != y["sha"] or x["size"] != y["size"] or x["data_aligned"] != y["data_aligned"]:
            changed += 1
            print("  CHANGED %-11s %s size 0x%X -> 0x%X  offset 0x%X -> 0x%X  align %d data_aligned %s -> %s"
                  % (x["kind"], x["guid"], x["size"], y["size"], x["offset"], y["offset"], x["align"], x["data_aligned"], y["data_aligned"]))
    misaligned = [(w, f) for w, v in (("orig", a), ("mod", b)) for f in v["files"] if f["kind"] not in ("pad", "ext-header") and not f["data_aligned"]]
    for w, f in misaligned:
        print("  NOTE %s: %s %s requires %d-byte alignment but its data is not aligned (pre-existing)" % (w, f["kind"], f["guid"], f["align"]))
    print("pad files orig:", ["0x%X/0x%X" % (f["offset"], f["size"]) for f in a["files"] if f["kind"] == "pad"])
    print("pad files mod :", ["0x%X/0x%X" % (f["offset"], f["size"]) for f in b["files"] if f["kind"] == "pad"])
    print("files differing: %d | checksum problems: %d" % (changed, len(bad)))
    sys.exit(0 if same_order and not bad else 1)


if __name__ == "__main__":
    main()
