"""Compare a modified GA-B85M-D3H F15 full SPI image against the stock one, region by region.

usage: verify_image.py <orig_image> <mod_image> [expected_pei_diffs]
Prints, per flash region, how many bytes differ and where. Everything outside the
FVMAIN_COMPACT firmware volume must be byte-identical, except for the two in-place NBPEI
bytes (one code byte and its FFS data checksum) in the PEI volume.
"""
import struct
import sys

REGIONS = [
    ("descriptor region", 0x000000, 0x001000),
    ("ME region", 0x001000, 0x500000),
    ("BIOS: NVAR FV", 0x500000, 0x550000),
    ("BIOS: FVMAIN_COMPACT FV", 0x550000, 0x730000),
    ("BIOS: PEI FV", 0x730000, 0x7E0000),
    ("BIOS: top 128K", 0x7E0000, 0x800000),
]
NBPEI_CODE_BYTE = 0x7D7C0F     # PE32 body 0x7D5E88 + 0x1D87, 0x24 -> 0x27
NBPEI_DATA_CHECKSUM = 0x7D5E31


def ranges(offsets):
    """Collapse a sorted list of ints into first..last ranges."""
    out, start, prev = [], None, None
    for o in offsets:
        if start is None:
            start = prev = o
        elif o == prev + 1:
            prev = o
        else:
            out.append((start, prev))
            start = prev = o
    if start is not None:
        out.append((start, prev))
    return out


def fv_header(img, base):
    zero, fsguid, fvlen, sig, attr, hdrlen, csum, extoff, rev = struct.unpack_from("<16s16sQ4sIHHHxB", img, base)
    assert sig == b"_FVH", "no firmware volume signature at 0x%X" % base
    words = struct.unpack_from("<%dH" % (hdrlen // 2), img, base)
    return dict(guid=fsguid, len=fvlen, attr=attr, hdrlen=hdrlen, checksum=sum(words) & 0xFFFF, rev=rev)


def main():
    orig = open(sys.argv[1], "rb").read()
    mod = open(sys.argv[2], "rb").read()
    assert len(orig) == len(mod) == 0x800000, "images must be 8 MB"
    ok = True
    for name, lo, hi in REGIONS:
        diffs = [i for i in range(lo, hi) if orig[i] != mod[i]]
        extra = ""
        if name.startswith("BIOS: PEI FV"):
            expected = sorted([NBPEI_CODE_BYTE, NBPEI_DATA_CHECKSUM])
            good = sorted(diffs) == expected
            extra = (" OK: exactly the NBPEI code byte (0x%02X->0x%02X) and its FFS data checksum (0x%02X->0x%02X)"
                     % (orig[NBPEI_CODE_BYTE], mod[NBPEI_CODE_BYTE], orig[NBPEI_DATA_CHECKSUM], mod[NBPEI_DATA_CHECKSUM])) if good else \
                    " UNEXPECTED: %s" % ["0x%X" % d for d in diffs[:12]]
            ok &= good
        elif name.startswith("BIOS: FVMAIN_COMPACT"):
            r = ranges(diffs)
            extra = " in %d range(s): %s" % (len(r), ", ".join("0x%X..0x%X" % x for x in r[:6]))
        else:
            good = not diffs
            extra = "" if good else " UNEXPECTED: %s" % ["0x%X" % d for d in diffs[:12]]
            ok &= good
        print("%-26s 0x%06X-0x%06X  %8d bytes differ%s" % (name, lo, hi, len(diffs), extra))
    for label, base in (("FVMAIN_COMPACT", 0x550000), ("PEI FV", 0x730000)):
        a, b = fv_header(orig, base), fv_header(mod, base)
        same = a == b and b["checksum"] == 0
        print("%-26s header: length 0x%X hdr 0x%X rev %d checksum 0x%04X -> %s" % (label, b["len"], b["hdrlen"], b["rev"], b["checksum"],
                                                                                       "identical to stock, checksum valid" if same else "DIFFERS/INVALID"))
        ok &= same
    print("RESULT:", "PASS" if ok else "FAIL")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
