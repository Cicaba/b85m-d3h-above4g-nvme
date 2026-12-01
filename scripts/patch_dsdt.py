"""Add an above-4G MMIO window to the DSDT of GA-B85M-D3H rev 1.0/1.1/1.2 firmware (F15).

usage: patch_dsdt.py <DSDT.dsl> <DSDTMod.dsl>

PCI0._CRS returns a raw byte buffer (BUF0) whose only memory window is the 32-bit one that the
AML code fills at run time from TLUD (top of low usable DRAM). This script
  * grows BUF0 by one QWordMemory resource descriptor (the same descriptor the ReBarUEFI
    "Broken 4G Decoding fix (Haswell and up)" uses) placed in front of the end tag, and
  * appends AML that fills it at run time with [max(TOP of DRAM, 4 GB) .. 512 GB - 1],
    using TUUD (top of upper usable DRAM, 19 bits at host bridge offset 0xA8).
Every edited piece of the source is asserted to occur exactly once.
"""
import sys

OLD_BUFFER = "Name (BUF0, Buffer (0x01D4)"
NEW_BUFFER = "Name (BUF0, Buffer (0x0202)"

OLD_TAIL = "                /* 01D0 */  0xB0, 0xFE, 0x79, 0x00"
NEW_TAIL = "\n".join([
    "                /* 01D0 */  0xB0, 0xFE, 0x8A, 0x2B, 0x00, 0x00, 0x0C, 0x03,  // ........",
    "                /* 01D8 */  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // ........",
    "                /* 01E0 */  0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,  // ........",
    "                /* 01E8 */  0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,  // ........",
    "                /* 01F0 */  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,  // ........",
    "                /* 01F8 */  0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,  // ........",
    "                /* 0200 */  0x79, 0x00",
])

OLD_CODE = "\n".join([
    "                CreateDWordField (BUF0, 0x01C2, M1MN)",
    "                CreateDWordField (BUF0, 0x01C6, M1MX)",
    "                CreateDWordField (BUF0, 0x01CE, M1LN)",
    "                M1MN = (TLUD << 0x14)",
    "                M1LN = ((M1MX - M1MN) + One)",
])
NEW_CODE = "\n".join([
    OLD_CODE,
    "                // QWord window at 0x01D2: filled in below (above-4G MMIO, 39-bit physical space)",
    "                CreateQWordField (BUF0, 0x01E0, M2MN)",
    "                CreateQWordField (BUF0, 0x01E8, M2MX)",
    "                CreateQWordField (BUF0, 0x01F8, M2LN)",
    "                M2MX = 0x07FFFFFFFFF",
    "                If ((TUUD >= 0x1000))",
    "                {",
    "                    M2MN = (TUUD << 0x14)",
    "                }",
    "                Else",
    "                {",
    "                    M2MN = 0x100000000",
    "                }",
    "                M2LN = ((M2MX - M2MN) + One)",
])

TOP_OF_SPACE = 0x7FFFFFFFFF      # 512 GB - 1: Haswell has a 39-bit physical address space


def once(text, needle, what):
    n = text.count(needle)
    assert n == 1, "%s: expected exactly once, found %d" % (what, n)


def main():
    src, dst = sys.argv[1], sys.argv[2]
    text = open(src, encoding="utf-8").read()
    assert "\r" not in text, "unexpected CR line endings"
    for name in ("M2MN", "M2MX", "M2LN"):
        once(text, name, "name " + name + " must not exist yet") if name in text else None
        assert name not in text, "name %s already used in the DSDT" % name
    once(text, OLD_BUFFER, "BUF0 declaration")
    once(text, OLD_TAIL, "BUF0 tail")
    once(text, OLD_CODE, "M1 window code")
    assert TOP_OF_SPACE == 0x7FFFFFFFFF
    text = text.replace(OLD_BUFFER, NEW_BUFFER).replace(OLD_TAIL, NEW_TAIL).replace(OLD_CODE, NEW_CODE)
    with open(dst, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    print("DSDT source patched: BUF0 0x1D4 -> 0x202 bytes (+0x2E QWord window + moved end tag); "
          "window = [max(TUUD<<20, 4GB) .. 0x%X]" % TOP_OF_SPACE)


if __name__ == "__main__":
    main()
