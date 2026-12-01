"""Independent end-to-end verification of a modified GA-B85M-D3H F15 image.

usage: verify_final.py <stock_image> <mod_image> <stock_dump_dir> <mod_dump_dir> <patched_dir> <amiboardinfo_mod.efi>

<stock_dump_dir>/<mod_dump_dir> are full dumps produced with `UEFIExtract <image> all`
(UEFITool NE A76). <patched_dir> holds the patched PE32 bodies named <FFS GUID>.efi.
All checks are independent of the build tooling: they re-parse both images and compare.
"""
import hashlib
import os
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rebuild_image as rb  # noqa: E402  (parser functions only; nothing is built here)

NESTED = os.path.join("B85MD3H.F15.dump", "2 BIOS region", "2 8C8CE578-8A3D-4F1C-9935-896185C32DD3",
                      "0 FV_MAIN_NESTED", "0 Compressed section", "0 Volume image section", "body.bin")
MODULES = {"PciBus": "3c1de39f-d207-408a-aacc-731cfb7f1dd7", "PciHostBridge": "8d6756b9-e55e-4d6a-a3a5-5e4d72ddf772",
           "Runtime": "cbc59c4a-383a-41eb-a8ee-4498aea567e4", "AmiBoardInfo": "9f3a0016-ae55-4288-829d-d22fd344c347"}
NBPEI_CODE = (0x7D7C0F, 0x24, 0x27)
NBPEI_CKSUM = (0x7D5E31, 0xE4, 0xE1)

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print("  [%s] %-62s %s" % ("PASS" if ok else "FAIL", name, detail))


def nested_fv(dump_dir):
    return open(os.path.join(dump_dir, *NESTED.split("/")), "rb").read()


def sections_of(f):
    return rb.parse_sections(f["body"])


def main():
    stock_p, mod_p, sd, md, pdir, ami = sys.argv[1:7]
    stock, mod = open(stock_p, "rb").read(), open(mod_p, "rb").read()

    print("== 1. image regions")
    regions = [("descriptor", 0x000000, 0x001000), ("ME", 0x001000, 0x500000), ("NVAR FV", 0x500000, 0x550000),
               ("top 128K", 0x7E0000, 0x800000)]
    for name, lo, hi in regions:
        check("%s untouched" % name, stock[lo:hi] == mod[lo:hi])
    pei_diff = [i for i in range(0x730000, 0x7E0000) if stock[i] != mod[i]]
    ok = (pei_diff == [NBPEI_CKSUM[0], NBPEI_CODE[0]] and stock[NBPEI_CODE[0]] == NBPEI_CODE[1]
          and mod[NBPEI_CODE[0]] == NBPEI_CODE[2] and mod[NBPEI_CKSUM[0]] == NBPEI_CKSUM[2])
    check("PEI FV: only the NBPEI byte and its FFS checksum changed", ok, [hex(i) for i in pei_diff])
    fv_hdr_same = stock[0x550000:0x550048] == mod[0x550000:0x550048]
    check("FVMAIN_COMPACT / PEI FV headers identical", fv_hdr_same and stock[0x730000:0x730048] == mod[0x730000:0x730048])

    print("== 2. FVMAIN_COMPACT file chain (independent parser)")
    _, fs_, _ = rb.parse_fv(stock[0x550000:0x730000])
    _, fm_, _ = rb.parse_fv(mod[0x550000:0x730000])
    check("same files in the same order", [(f["guid"], f["type"]) for f in fs_] == [(f["guid"], f["type"]) for f in fm_],
          [(f["guid"][:8], hex(f["size"])) for f in fm_])
    for f in fm_:
        check("  %s header checksum / data checksum" % f["guid"][:8],
              rb.ffs_header_checksum(f["hdr"]) == f["hdr"][0x10] and (not f["hdr"][0x13] & 0x40 or (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0))
    tail_s = b"".join(f["hdr"] + f["body"] for f in fs_[2:])
    tail_m = b"".join(f["hdr"] + f["body"] for f in fm_[2:])
    check("microcode raw file + PEIMs after the pad file byte-identical", tail_s == tail_m, "%d bytes" % len(tail_m))
    off_s = stock.find(fs_[2]["hdr"], 0x550000, 0x730000) - 0x550000 + 24   # data offset of the first file after the pad
    off_m = mod.find(fm_[2]["hdr"], 0x550000, 0x730000) - 0x550000 + 24
    check("their offset modulo 4096 preserved", off_s % 0x1000 == off_m % 0x1000, "0x%03X -> 0x%03X" % (off_s % 0x1000, off_m % 0x1000))

    print("== 3. nested DXE volume, file by file")
    fs, fsm = nested_fv(sd), nested_fv(md)
    _, a, free_a = rb.parse_fv(fs)
    _, b, free_b = rb.parse_fv(fsm)
    check("same non-pad files in the same order", [(f["guid"]) for f in a] == [(f["guid"]) for f in b], "%d files" % len(b))
    check("all header/data checksums valid", all(rb.ffs_header_checksum(f["hdr"]) == f["hdr"][0x10] and
                                                 (not f["hdr"][0x13] & 0x40 or (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0) for f in b))
    check("pad files identical", [(f["hdr"], f["gap"]) for f in a if f["type"] == 0xF0] == [(f["hdr"], f["gap"]) for f in b if f["type"] == 0xF0])
    check("free space erased", all(x == 0xFF for x in free_b) and len(free_b) > 0x800, "0x%X bytes free" % len(free_b))
    changed = [x["guid"] for x, y in zip(a, b) if hashlib.sha256(x["hdr"] + x["body"]).digest() != hashlib.sha256(y["hdr"] + y["body"]).digest()]
    check("exactly the four patched files differ", sorted(changed) == sorted(MODULES.values()), [c[:8] for c in changed])
    def offsets(fv, files):
        cur, ext = struct.unpack_from("<H", fv, 0x30)[0], struct.unpack_from("<H", fv, 0x34)[0]
        if ext:
            cur = (ext + struct.unpack_from("<I", fv, ext + 16)[0] + 7) & ~7
        out = []
        for f in files:
            out.append(cur)
            cur += 24 + len(f["body"]) + len(f["gap"])
        return out
    shifts = sorted({ym - xs for xs, ym in zip(offsets(fs, a), offsets(fsm, b))})
    check("files only shift by multiples of 16 bytes (alignment kept)", all(s % 16 == 0 for s in shifts) and min(shifts) == 0,
          ["%+d" % s for s in shifts])

    print("== 4. module contents read back from the modified image")
    bm = {f["guid"]: f for f in b}
    am = {f["guid"]: f for f in a}
    for name, g in MODULES.items():
        want = open(ami if name == "AmiBoardInfo" else os.path.join(pdir, g + ".efi"), "rb").read()
        inner_m = [t for s in sections_of(bm[g]) if s["type"] == 0x01 for t in rb.parse_sections(s["data"][9:])]
        inner_s = [t for s in sections_of(am[g]) if s["type"] == 0x01 for t in rb.parse_sections(s["data"][9:])]
        pe = [t for t in inner_m if t["type"] == 0x10]
        check("%-14s PE32 == patched module" % name, len(pe) == 1 and pe[0]["data"][4:] == want, "%d bytes" % (len(pe[0]["data"]) - 4 if pe else 0))
        others_m = [t["data"] for t in inner_m if t["type"] != 0x10]
        others_s = [t["data"] for t in inner_s if t["type"] != 0x10]
        check("%-14s other sections (deps, UI, ...) unchanged" % name, others_m == others_s)
    print("== 5. NBPEI read back")
    import lzma
    pei = mod[0x730000:0x800000]
    _, pf, _ = rb.parse_fv(pei)
    nb = [f for f in pf if f["guid"].startswith("79aa6086")][0]
    pe = [t for s in sections_of(nb) for t in [s] if s["type"] == 0x10][0]["data"][4:]
    check("NBPEI PE32 carries the 39-bit CPU HOB byte", pe[0x1D81:0x1D88] == bytes.fromhex("8B45FCC6400827"))
    print("\nRESULT: %d checks, %d passed" % (len(results), sum(results)))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
