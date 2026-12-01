"""PE viewer / disassembler helper for UEFI modules (read-only analysis).

usage:
  disasm.py <pylib_dir> <pe_file> info
  disasm.py <pylib_dir> <pe_file> dis <rva|va|off> <start_hex> <nbytes_hex>
  disasm.py <pylib_dir> <pe_file> hex <rva|va|off> <start_hex> <nbytes_hex>
  disasm.py <pylib_dir> <pe_file> xref <rva|va|off> ... (same as dis, without address counter)

Addresses are printed as RVAs. RIP-relative operands are annotated with the
target RVA and the first bytes stored there. Output is ASCII-only.
"""
import struct
import sys
import uuid


def load_pe(path):
    data = open(path, "rb").read()
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[e_lfanew:e_lfanew + 4] == b"PE\0\0", "not a PE file"
    machine, nsec, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
    opt = e_lfanew + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    if magic == 0x20B:  # PE32+
        entry = struct.unpack_from("<I", data, opt + 16)[0]
        image_base = struct.unpack_from("<Q", data, opt + 24)[0]
    else:
        entry = struct.unpack_from("<I", data, opt + 16)[0]
        image_base = struct.unpack_from("<I", data, opt + 28)[0]
    size_of_image = struct.unpack_from("<I", data, opt + 56)[0]
    sec = opt + opt_size
    sections = []
    for i in range(nsec):
        name, vsize, va, rawsize, rawptr = struct.unpack_from("<8sIIII", data, sec + 40 * i)
        sections.append((name.rstrip(b"\0").decode("latin1"), va, vsize, rawptr, rawsize))
    return dict(data=data, machine=machine, entry=entry, base=image_base,
                size_of_image=size_of_image, sections=sections, magic=magic)


def to_off(pe, rva):
    for _, va, vsize, rawptr, rawsize in pe["sections"]:
        if va <= rva < va + max(vsize, rawsize):
            delta = rva - va
            if delta < rawsize:
                return rawptr + delta
            return None  # inside virtual (zero-filled) part
    return None


def off_to_rva(pe, off):
    for _, va, vsize, rawptr, rawsize in pe["sections"]:
        if rawptr <= off < rawptr + rawsize:
            return va + off - rawptr
    return None


def resolve(pe, kind, value):
    """Return RVA for an address given as rva / va / off."""
    if kind == "rva":
        return value
    if kind == "va":
        return value - pe["base"]
    if kind == "off":
        return off_to_rva(pe, value)
    raise ValueError(kind)


def cmd_info(pe):
    names = {0x8664: "x86-64 (PE32+)", 0x14C: "i386 (PE32)", 0xAA64: "ARM64"}
    print(f"machine       : {names.get(pe['machine'], hex(pe['machine']))}")
    print(f"image base    : 0x{pe['base']:X}")
    print(f"entry (rva)   : 0x{pe['entry']:X}")
    print(f"size of image : 0x{pe['size_of_image']:X}  (file 0x{len(pe['data']):X})")
    print(f"{'section':10} {'rva':>8} {'vsize':>8} {'raw off':>8} {'rawsize':>8}")
    for name, va, vsize, rawptr, rawsize in pe["sections"]:
        print(f"{name:10} {va:8X} {vsize:8X} {rawptr:8X} {rawsize:8X}")


def cmd_hex(pe, rva, nbytes):
    off = to_off(pe, rva)
    if off is None:
        print("rva not backed by file data")
        return
    blob = pe["data"][off:off + nbytes]
    for i in range(0, len(blob), 16):
        row = blob[i:i + 16]
        print(f"{rva + i:08X}  " + " ".join(f"{b:02X}" for b in row) +
              "   " + "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in row))


def cmd_dis(libdir, pe, rva, nbytes):
    sys.path.insert(0, libdir)
    import capstone
    off = to_off(pe, rva)
    if off is None:
        print("rva not backed by file data")
        return
    code = pe["data"][off:off + nbytes]
    mode32 = pe["machine"] == 0x14C
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32 if mode32 else capstone.CS_MODE_64)
    md.detail = True
    data_sections = [s for s in pe["sections"]]
    for insn in md.disasm(code, rva):
        line = f"{insn.address:08X}  {insn.bytes.hex():<24} {insn.mnemonic} {insn.op_str}"
        note = ""
        for op in insn.operands:
            if op.type == capstone.x86.X86_OP_MEM and op.mem.base == capstone.x86.X86_REG_RIP:
                target = insn.address + insn.size + op.mem.disp
                tsec = next((s for s in data_sections if s[1] <= target < s[1] + max(s[2], s[4])), None)
                tname = tsec[0] if tsec else "?"
                toff = to_off(pe, target)
                raw = pe["data"][toff:toff + 16] if toff is not None else b""
                note += f"  ; ->rva 0x{target:X} ({tname}) [" + raw.hex() + "]"
                if len(raw) == 16 and tname in (".data", ".rdata") and target % 4 == 0:
                    note += " guid=" + str(uuid.UUID(bytes_le=raw))
            elif op.type == capstone.x86.X86_OP_IMM and 0x400 <= op.imm < pe["size_of_image"]:
                note += f"  ; imm rva 0x{op.imm:X}"
        print(line + note)


def main():
    libdir, path, cmd = sys.argv[1], sys.argv[2], sys.argv[3]
    pe = load_pe(path)
    if cmd == "info":
        cmd_info(pe)
    elif cmd in ("dis", "hex"):
        rva = resolve(pe, sys.argv[4], int(sys.argv[5], 16))
        size = int(sys.argv[6], 16)
        if cmd == "dis":
            cmd_dis(libdir, pe, rva, size)
        else:
            cmd_hex(pe, rva, size)
    else:
        raise SystemExit(__doc__)


if __name__ == "__main__":
    main()
