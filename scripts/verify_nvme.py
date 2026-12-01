"""Independent verification of the NVMe-injected GA-B85M-D3H F15 image (Above-4G mod + Nvme driver).

usage: verify_nvme.py <stock> <mod> <new> <stock_dump> <mod_dump> <new_dump> <pe_mod_dir> <amiboardinfo_mod.efi> <donor_nvme_pe32>

<stock>/<mod>/<new>       8 MB images: official F15, the Above-4G mod, the NVMe-injected image.
<*_dump>                  `UEFIExtract <image> all` dumps (UEFITool NE A76) of the three images.
<pe_mod_dir>              patched PE32 bodies of PciBus / PciHostBridge / Runtime named <FFS GUID>.efi.
<donor_nvme_pe32>         the Nvme PE32 body as extracted from the donor firmware (GA-Z97X-UD5H F10).

The chain of checks is "new == mod + one added file": every byte outside FVMAIN_COMPACT must equal the
mod image, every existing module must be identical, and only the Nvme file may be new. Nothing here
shares code with the build step; only the parsers of rebuild_image.py are used.
"""
import hashlib
import lzma
import os
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rebuild_image as rb  # noqa: E402  (parsers only)

NESTED = os.path.join("B85MD3H.F15.dump", "2 BIOS region", "2 8C8CE578-8A3D-4F1C-9935-896185C32DD3",
                      "0 FV_MAIN_NESTED", "0 Compressed section", "0 Volume image section", "body.bin")
MODULES = {"PciBus": "3c1de39f-d207-408a-aacc-731cfb7f1dd7", "PciHostBridge": "8d6756b9-e55e-4d6a-a3a5-5e4d72ddf772",
           "Runtime": "cbc59c4a-383a-41eb-a8ee-4498aea567e4", "AmiBoardInfo": "9f3a0016-ae55-4288-829d-d22fd344c347"}
NVME_GUID = "634e8db5-c432-43be-a653-9ca2922cc458"
NBPEI_CODE = (0x7D7C0F, 0x24, 0x27)
NBPEI_CKSUM = (0x7D5E31, 0xE4, 0xE1)
A, B = rb.FV_COMPACT_BASE, rb.FV_COMPACT_END

results = []


def check(name, ok, detail=""):
    results.append(ok)
    print("  [%s] %-64s %s" % ("PASS" if ok else "FAIL", name, detail))
    return ok


def sha(b):
    return hashlib.sha256(b).hexdigest()


def outer(img):
    """-> (ffs header, compression section data, decompressed stream) of the FV_MAIN_NESTED file."""
    hdr = img[rb.FILE_OFF:rb.FILE_OFF + 24]
    size = hdr[0x14] | (hdr[0x15] << 8) | (hdr[0x16] << 16)
    body = img[rb.FILE_OFF + 24:rb.FILE_OFF + size]
    secs = rb.parse_sections(body)
    assert len(secs) == 1 and secs[0]["type"] == 0x01 and secs[0]["pad"] == 0, "outer file layout"
    sec = secs[0]["data"]                       # size(3) type(1) | uncompressed length(4) | compression type(1) | LZMA: props(5) size(8) data
    assert sec[8] == 2 and sec[9] == 0x5D and sec[10:14] == struct.pack("<I", 1 << 23), "outer compression section"
    dec = lzma.decompress(sec[22:], format=lzma.FORMAT_RAW, filters=rb.LZMA_FILTERS)
    assert len(dec) == struct.unpack_from("<I", sec, 4)[0] == struct.unpack_from("<Q", sec, 14)[0], "decompressed size"
    vis = dec[0] | (dec[1] << 8) | (dec[2] << 16)
    assert dec[3] == 0x17
    return hdr, body, dec[4:vis], dec[vis:]


def offsets(fv, files):
    cur = struct.unpack_from("<H", fv, 0x30)[0]
    out = []
    for f in files:
        out.append(cur)
        cur += 24 + len(f["body"]) + len(f["gap"])
    return out


def pe32_of(f):
    inner = [t for s in rb.parse_sections(f["body"]) if s["type"] == 0x01 for t in rb.parse_sections(s["data"][9:])]
    return [t for t in inner if t["type"] == 0x10], [t["data"] for t in inner if t["type"] != 0x10]


def first_pe32(f):
    """PE32 body of a file that carries it directly (PEI volume modules) or inside a compression-NONE wrapper."""
    for s in rb.parse_sections(f["body"]):
        if s["type"] == 0x10:
            return s["data"][4:]
        if s["type"] == 0x01:
            for t in rb.parse_sections(s["data"][9:]):
                if t["type"] == 0x10:
                    return t["data"][4:]
    raise AssertionError("no PE32 section")


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    stock_p, mod_p, new_p, sd, md, nd, pdir, ami, donor = sys.argv[1:10]
    stock, mod, new = open(stock_p, "rb").read(), open(mod_p, "rb").read(), open(new_p, "rb").read()
    print("images: stock %s..  mod %s..  new %s.." % (sha(stock)[:16], sha(mod)[:16], sha(new)[:16]))
    check("all three images are 8 MB", len(stock) == len(mod) == len(new) == 0x800000)

    print("== 1. everything outside FVMAIN_COMPACT")
    for name, lo, hi in (("descriptor", 0x000000, 0x001000), ("ME", 0x001000, 0x500000), ("NVAR FV", 0x500000, 0x550000),
                         ("top 128K", 0x7E0000, 0x800000)):
        check("%s: new == mod" % name, new[lo:hi] == mod[lo:hi])
    pei_diff = [i for i in range(0x730000, 0x7E0000) if stock[i] != new[i]]
    check("PEI FV: new == mod, and vs stock only the NBPEI byte + its checksum",
          new[0x730000:0x7E0000] == mod[0x730000:0x7E0000] and pei_diff == [NBPEI_CKSUM[0], NBPEI_CODE[0]]
          and new[NBPEI_CODE[0]] == NBPEI_CODE[2] and new[NBPEI_CKSUM[0]] == NBPEI_CKSUM[2])
    check("FVMAIN_COMPACT / PEI FV headers identical", new[A:A + 0x48] == mod[A:A + 0x48] and new[0x730000:0x730048] == mod[0x730000:0x730048])

    print("== 2. FVMAIN_COMPACT file chain")
    _, fm_, _ = rb.parse_fv(mod[A:B])
    _, fn_, free_n = rb.parse_fv(new[A:B])
    check("same files in the same order as the mod image",
          [(f["guid"], f["type"]) for f in fm_] == [(f["guid"], f["type"]) for f in fn_],
          [(f["guid"][:8], hex(f["size"])) for f in fn_])
    for f in fn_:
        ok = rb.ffs_header_checksum(f["hdr"]) == f["hdr"][0x10] and (not f["hdr"][0x13] & 0x40 or (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0)
        check("  %s header/data checksum valid" % f["guid"][:8], ok)
    check("microcode raw file + PEIMs after the pad file byte-identical to the mod image",
          b"".join(f["hdr"] + f["body"] for f in fm_[2:]) == b"".join(f["hdr"] + f["body"] for f in fn_[2:]), "%d bytes" % sum(len(f["hdr"]) + len(f["body"]) for f in fn_[2:]))
    _, fs0, _ = rb.parse_fv(stock[A:B])
    off = lambda fs, img: img.find(fs[2]["hdr"], A, B) - A + 24   # noqa: E731  (data offset of the microcode file)
    check("their offset modulo 4096 preserved (stock, mod and new)",
          off(fs0, stock) % 0x1000 == off(fm_, mod) % 0x1000 == off(fn_, new) % 0x1000,
          "0x%X -> 0x%X -> 0x%X (mod 0x%03X)" % (off(fs0, stock), off(fm_, mod), off(fn_, new), off(fn_, new) % 0x1000))
    gap_start = rb.FILE_OFF + fn_[0]["size"]
    pad_start = (gap_start + 7) & ~7
    rest_start = pad_start + fn_[1]["size"]
    check("erased gap before the pad file, pad file valid and 8-byte multiple, erased tail",
          all(b == 0xFF for b in new[gap_start:pad_start]) and fn_[1]["type"] == 0xF0 and fn_[1]["size"] % 8 == 0
          and fn_[1]["size"] >= 24 and rb.ffs_header_checksum(fn_[1]["hdr"]) == fn_[1]["hdr"][0x10]
          and all(b == 0xFF for b in new[rest_start + sum(len(f["hdr"]) + len(f["body"]) for f in fn_[2:]):B]),
          "pad 0x%X bytes at 0x%X, %d bytes free" % (fn_[1]["size"], pad_start, len(free_n)))

    print("== 3. nested DXE volume")
    hm, bm, fvm, trm = outer(mod)
    hn, bn, fvn, trn = outer(new)
    diff_h = [i for i in range(24) if hn[i] != hm[i]]
    check("outer FFS header: only the size and the two checksums differ",
          set(diff_h) <= {0x10, 0x11, 0x14, 0x15, 0x16} and hn[0x12:0x14] == hm[0x12:0x14] == bytes([0x0B, 0x40]) and hn[0x17] == hm[0x17] == 0xF8,
          "bytes %s, size 0x%X -> 0x%X" % ([hex(i) for i in diff_h], hm[0x14] | (hm[0x15] << 8) | (hm[0x16] << 16),
                                           hn[0x14] | (hn[0x15] << 8) | (hn[0x16] << 16)))
    check("trailing section after the volume image identical", trm == trn, "%d bytes" % len(trn))
    hmh, fmo, free_m = rb.parse_fv(fvm)
    hnh, fno, freeo = rb.parse_fv(fvn)
    regions = {"FvLength": set(range(0x20, 0x28)), "header checksum": {0x32, 0x33}, "block count": set(range(0x38, 0x3C))}
    changed = {i for i in range(len(hmh)) if hmh[i] != hnh[i]}
    check("volume header changed only in FvLength, header checksum and block count",
          changed and changed <= set().union(*regions.values()) and all(changed & r for r in regions.values()) and len(hnh) == len(hmh),
          "bytes %s" % sorted(hex(i) for i in changed))
    n_blocks, block = struct.unpack_from("<II", hnh, 0x38)
    check("FvLength is a whole number of 4 KB blocks and the block map says so",
          len(fvn) % 0x1000 == 0 and block == 0x1000 and n_blocks * block == len(fvn) == struct.unpack_from("<Q", hnh, 0x20)[0],
          "0x%X -> 0x%X (%d blocks)" % (len(fvm), len(fvn), n_blocks))
    check("volume header checksum valid", sum(struct.unpack_from("<%dH" % (len(hnh) // 2), hnh, 0)) & 0xFFFF == 0 and len(hnh) == len(hmh))
    check("same files in the same order, plus exactly one at the end",
          [(f["guid"], f["hdr"], f["body"], f["gap"]) for f in fno[:-1]] == [(f["guid"], f["hdr"], f["body"], f["gap"]) for f in fmo]
          and len(fno) == len(fmo) + 1 and fno[-1]["guid"] == NVME_GUID, "%d -> %d files" % (len(fmo), len(fno)))
    check("no offset change for any existing file", offsets(fvm, fmo) == offsets(fvn, fno[:-1]), "last old file at 0x%X" % offsets(fvn, fno[:-1])[-1])
    check("all header/data checksums valid", all(rb.ffs_header_checksum(f["hdr"]) == f["hdr"][0x10] and
                                                 (not f["hdr"][0x13] & 0x40 or (sum(f["body"]) + f["hdr"][0x11]) & 0xFF == 0) for f in fno))
    check("free space erased", all(b == 0xFF for b in freeo) and len(freeo) >= 0x1000,
          "0x%X bytes free (was 0x%X)" % (len(freeo), len(free_m)))
    n = fno[-1]
    check("Nvme file: DXE driver, CHECKSUM attribute, state as the other files",
          n["type"] == 0x07 and n["attrs"] == 0x40 and n["hdr"][0x17] == fno[0]["hdr"][0x17] and n["align"] == 1, "size 0x%X" % n["size"])
    top = rb.parse_sections(n["body"])
    check("Nvme file: no dependency section, one compression-NONE wrapper",
          [t["type"] for t in top] == [0x01] and top[0]["data"][8] == 0 and struct.unpack_from("<I", top[0]["data"], 4)[0] == len(top[0]["data"]) - 9)
    pe, others = pe32_of(n)
    want = open(donor, "rb").read()
    check("Nvme PE32 == donor PE32", len(pe) == 1 and pe[0]["data"][4:] == want, "%d bytes, sha256 %s.." % (len(want), sha(want)[:16]))
    check("Nvme other sections: one UI section named 'Nvme'", len(others) == 1 and others[0][3] == 0x15
          and others[0][4:].decode("utf-16-le") == "Nvme\0", repr(others[0][4:].decode("utf-16-le")))
    e = struct.unpack_from("<I", pe[0]["data"], 4 + 0x3C)[0]
    ph = pe[0]["data"][4 + e:]                  # "PE\0\0" + COFF header (20 bytes) + optional header
    opt = 4 + 20
    check("Nvme PE32+: x64, boot/runtime driver, relocatable, aligned like the F15 modules",
          struct.unpack_from("<H", ph, 4)[0] == 0x8664 and struct.unpack_from("<H", ph, 4 + 18)[0] & 1 == 0
          and struct.unpack_from("<H", ph, opt + 68)[0] in (11, 12)
          and struct.unpack_from("<I", ph, opt + 32)[0] == struct.unpack_from("<I", ph, opt + 36)[0] == 0x20
          and struct.unpack_from("<I", ph, opt + 112 + 5 * 8)[0] != 0, "subsystem %d" % struct.unpack_from("<H", ph, opt + 68)[0])

    print("== 4. the Above-4G changes are still in place (read back from the new image)")
    _, _, fv_s, _ = outer(stock)
    _, fs, _ = rb.parse_fv(fv_s)
    for name, g in MODULES.items():
        want_m = open(ami if name == "AmiBoardInfo" else os.path.join(pdir, g + ".efi"), "rb").read()
        pm, om = pe32_of({f["guid"]: f for f in fno}[g])
        ps, os_ = pe32_of({f["guid"]: f for f in fs}[g])
        check("%-14s PE32 == patched module, other sections unchanged" % name,
              len(pm) == 1 and pm[0]["data"][4:] == want_m and om == os_, "%d bytes" % len(want_m))
    changed_vs_stock = [x["guid"] for x, y in zip(fs, fno[:-1]) if x["hdr"] + x["body"] != y["hdr"] + y["body"]]
    check("exactly the four patched modules differ from stock", sorted(changed_vs_stock) == sorted(MODULES.values()), [c[:8] for c in changed_vs_stock])
    pei = new[0x730000:0x800000]
    _, pf, _ = rb.parse_fv(pei)
    nb = [f for f in pf if f["guid"].startswith("79aa6086")][0]
    check("NBPEI PE32 carries the 39-bit CPU HOB byte", first_pe32(nb)[0x1D81:0x1D88] == bytes.fromhex("8B45FCC6400827"))

    print("== 5. UEFIExtract dumps (independent tool)")
    check("nested volume extracted by UEFIExtract: new == bytes decompressed here", open(os.path.join(nd, *NESTED.split("/")), "rb").read() == fvn)
    check("nested volume extracted by UEFIExtract: mod == bytes decompressed here", open(os.path.join(md, *NESTED.split("/")), "rb").read() == fvm)
    rep = [l for l in open(os.path.join(nd, "B85MD3H.F15.report.txt"), encoding="utf-8", errors="replace").read().splitlines()]
    row = [l for l in rep if NVME_GUID.upper() in l]
    check("UEFIExtract report lists it as a DXE driver named Nvme", len(row) == 1 and "DXE driver" in row[0] and row[0].rstrip().endswith("Nvme"), row[0].strip()[-90:] if row else "")
    folder = [os.path.join(dp) for dp, dn, fn in os.walk(nd) if os.path.basename(dp).endswith(" Nvme") and "body.bin" in fn]
    got = [open(os.path.join(d, "0 Compressed section", "0 PE32 image section", "body.bin"), "rb").read() for d in folder if
           os.path.exists(os.path.join(d, "0 Compressed section", "0 PE32 image section", "body.bin"))]
    check("PE32 re-extracted by UEFIExtract from the new image == donor PE32", len(got) == 1 and got[0] == want, "sha256 %s" % sha(got[0]) if got else "")
    rows = lambda dump: [tuple(x.strip() for x in l.split("|")) for l in open(os.path.join(dump, "B85MD3H.F15.report.txt"), encoding="utf-8", errors="replace").read().splitlines() if l.strip()]   # noqa: E731
    content = lambda r: (tuple(r) + ("",) * 7)[:2] + (tuple(r) + ("",) * 7)[3:7]   # noqa: E731  type, subtype, size, CRC32, GUID, name (not the offset)
    rm, rn = rows(md), rows(nd)
    files_m = [r for r in rm if r[0] == "File"]
    files_n = [content(r) for r in rn if r[0] == "File"]
    missing = [r for r in files_m if content(r) not in files_n]
    changed_names = sorted(r[-1].strip(" -") for r in missing)     # the pad-file row has one column less; its name is the last one
    check("every module row of the mod report reappears in the new report, except the two outer files whose size changed",
          changed_names == ["FV_MAIN_NESTED", "Padding file"], "%d module rows; changed: %s" % (len(files_m), changed_names))
    check("the new report has exactly one module row more than the mod report", len(files_n) == len(files_m) + 1)

    print("\nRESULT: %d checks, %d passed" % (len(results), sum(results)))
    sys.exit(0 if all(results) else 1)


if __name__ == "__main__":
    main()
