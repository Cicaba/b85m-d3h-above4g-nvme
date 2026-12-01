"""Static analysis of DXE drivers taken from another firmware, before injecting them into F15.

usage: nvme_analyze.py <target_dump_dir> <donor_file_dir> [<donor_file_dir> ...] --donor-dump <donor_dump_dir> [--pylib <dir>]

<target_dump_dir>   `UEFIExtract <image> all` dump of the firmware that will receive the driver.
<donor_file_dir>    one UEFIExtract file folder (header.bin / body.bin) holding the driver.
<donor_dump_dir>    `UEFIExtract <donor image> all` dump, used to see which other donor modules
                    share a GUID with the driver.
--pylib <dir>       directory with the capstone package; with it the GUID list is restricted to the
                    data the code addresses RIP-relatively (much more precise).

For every driver it prints the FFS header, the section list, the PE headers, the DXE dependency
expression and the GUIDs it references, telling for each one whether it also occurs in the
target firmware (and in which modules) and in which other donor modules.
Read-only; nothing is written.
"""
import hashlib
import lzma
import os
import re
import struct
import sys
import uuid

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rebuild_image as rb  # noqa: E402

# A few well-known GUIDs, for orientation only (the presence check does not depend on this table).
KNOWN = {
    "4cf5b200-68b8-4ca5-9eec-b23e3f50029a": "EFI_PCI_IO_PROTOCOL",
    "2f707ebb-4a1a-11d4-9a38-0090273fc14d": "EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL",
    "18a031ab-b443-4d1a-a5c0-0c09261e9f71": "EFI_DRIVER_BINDING_PROTOCOL",
    "6a7a5cff-e8d9-4f70-bada-75ab3025ce14": "EFI_COMPONENT_NAME2_PROTOCOL",
    "107a772c-d5e1-11d4-9a46-0090273fc14d": "EFI_COMPONENT_NAME_PROTOCOL",
    "5b1b31a1-9562-11d2-8e3f-00a0c969723b": "EFI_LOADED_IMAGE_PROTOCOL",
    "bc62157e-3e33-4fec-9920-2d3b36d750df": "EFI_LOADED_IMAGE_DEVICE_PATH_PROTOCOL",
    "09576e91-6d3f-11d2-8e39-00a0c969723b": "EFI_DEVICE_PATH_PROTOCOL",
    "0379be4e-d706-437d-b037-edb82fb772a4": "EFI_DEVICE_PATH_UTILITIES_PROTOCOL",
    "964e5b22-6459-11d2-8e39-00a0c969723b": "EFI_BLOCK_IO_PROTOCOL",
    "a77b2472-e282-4e9f-a245-c2c0e27bbcc1": "EFI_BLOCK_IO2_PROTOCOL",
    "ce345171-ba0b-11d2-8e4f-00a0c969723b": "EFI_DISK_IO_PROTOCOL",
    "52c78312-8edc-4233-98f2-1a5aa93e0df7": "EFI_NVM_EXPRESS_PASSHRU_PROTOCOL",
    "d2b2b828-0826-48a7-b3df-983c006024f0": "EFI_STATUS_CODE_RUNTIME_PROTOCOL",
    "27abf055-b1b8-4c26-8048-748f37baa2df": "EVENT_GROUP_EXIT_BOOT_SERVICES",
    "7ce88fb3-4bd7-4679-87a8-a8d8dee50d2b": "EVENT_GROUP_READY_TO_BOOT",
    "cf8034be-6768-4d8b-b739-7cce683a9fbe": "EFI_PCI_HOST_BRIDGE_RESOURCE_ALLOCATION_PROTOCOL",
    "13a3f0f6-264a-3ef0-f2e0-dec512342f34": "EFI_PCD_PROTOCOL",
    "11b34006-d85b-4d0a-a290-d5a571310ef7": "PCD_PROTOCOL",
    "914aebe7-4635-459b-aa1c-11e219b03a10": "gEfiMdePkgTokenSpaceGuid",
    "c68ed8e2-9dc6-4cbd-a0de-0ebea5c56ad9": "EFI_SMM_COMMUNICATION_PROTOCOL",
    "e5dd1403-d622-c24e-8488-c71b17f5e802": "EFI_ADAPTER_INFORMATION_PROTOCOL",
}
DEPEX_OPS = {0: "BEFORE", 1: "AFTER", 2: "PUSH", 3: "AND", 4: "OR", 5: "NOT", 6: "TRUE", 7: "FALSE", 8: "END", 9: "SOR"}
DIR_NAMES = ["export", "import", "resource", "exception", "certificate", "baseReloc", "debug", "arch", "globalPtr", "tls",
             "loadConfig", "boundImport", "iat", "delayImport", "clr", "reserved"]
SUBSYSTEMS = {10: "EFI_APPLICATION", 11: "EFI_RUNTIME_DRIVER", 12: "EFI_BOOT_SERVICE_DRIVER"}


def module_name(path):
    """UEFIExtract names file folders '<index> <UI name>'; return the innermost one that is not a section."""
    names = [p for p in re.split(r"[\\/]", path)
             if re.match(r"^\d+ ", p) and not p.endswith(" section") and not re.match(r"^\d+ [0-9A-F]{8}-", p)]
    return names[-1] if names else os.path.basename(os.path.dirname(path))


def load_modules(dump_dir):
    """[(module name, bytes)] over every extracted module (file bodies and section bodies)."""
    mods = []
    for dp, _dn, fn in os.walk(dump_dir):
        if "body.bin" not in fn:
            continue
        try:
            b = open(os.path.join(dp, "body.bin"), "rb").read()
        except OSError:
            continue
        mods.append((module_name(dp), b))
    return mods


def occurrences(mods, window, ignore=None):
    """Names of the modules that contain `window` anywhere."""
    return sorted({name for name, b in mods if name != ignore and b.find(window) >= 0})


LZMA_SECTION_GUIDS = {"97e409e6-4cc1-11d9-81f6-000000000000": "AMI LZMA", "ee4e5898-3914-4259-9d6e-dc7bd79403cf": "Intel LZMA"}


def lzma_raw(payload):
    """LZMA-alone stream: 1 byte properties, 4 bytes dictionary size, 8 bytes uncompressed size."""
    d, dic = payload[0], struct.unpack_from("<I", payload, 1)[0]
    lc, lp, pb = d % 9, (d // 9) % 5, (d // 9) // 5
    out = lzma.decompress(payload[13:], format=lzma.FORMAT_RAW,
                          filters=[{"id": lzma.FILTER_LZMA1, "dict_size": dic, "lc": lc, "lp": lp, "pb": pb}])
    assert len(out) == struct.unpack_from("<Q", payload, 5)[0], "LZMA uncompressed size mismatch"
    return out


def expand(body):
    """-> (top-level sections, effective sections after unwrapping compression sections)"""
    top = rb.parse_sections(body)
    effective = []
    for s in top:
        d = s["data"]
        if s["type"] == 0x01:                                    # EFI_SECTION_COMPRESSION, type NONE
            assert d[8] == 0 and struct.unpack_from("<I", d, 4)[0] == len(d) - 9, "not an uncompressed compression section"
            effective += rb.parse_sections(d[9:])
        elif s["type"] == 0x02:                                  # EFI_SECTION_GUID_DEFINED
            g = str(uuid.UUID(bytes_le=bytes(d[4:20])))
            off = struct.unpack_from("<H", d, 20)[0]
            assert g in LZMA_SECTION_GUIDS, "unknown GUID-defined section " + g
            effective += rb.parse_sections(lzma_raw(d[off:]))
        else:
            effective.append(s)
    return top, effective


def pe_info(pe):
    """-> (list of (name, value) pairs, [(name, vsize, vaddr, vsize_raw, rawptr, flags)])"""
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    assert pe[e:e + 4] == b"PE\0\0", "not a PE"
    mach, nsec, ts, _symp, _nsym, optsz, chars = struct.unpack_from("<HHIIIHH", pe, e + 4)
    opt = e + 24
    magic = struct.unpack_from("<H", pe, opt)[0]
    if magic != 0x20B:
        raise SystemExit("not a PE32+ image")
    codesz, initsz, uninitsz, entry, base_code = struct.unpack_from("<IIIII", pe, opt + 4)
    img_base = struct.unpack_from("<Q", pe, opt + 0x18)[0]
    salign, falign = struct.unpack_from("<II", pe, opt + 0x20)
    maj_os, min_os, maj_img, min_img, maj_sub, min_sub = struct.unpack_from("<HHHHHH", pe, opt + 0x28)
    size_img, size_hdr, _checksum, subsys, dllchars = struct.unpack_from("<IIIHH", pe, opt + 0x38)
    stack_res, stack_com, heap_res, heap_com = struct.unpack_from("<QQQQ", pe, opt + 0x48)
    nrva = struct.unpack_from("<I", pe, opt + 0x6C)[0]
    dirs = [struct.unpack_from("<II", pe, opt + 0x70 + 8 * i) for i in range(min(nrva, 16))]
    out = [("machine", "0x%04X%s" % (mach, "  (x64)" if mach == 0x8664 else "  (NOT x64)")),
           ("characteristics", "0x%04X%s%s" % (chars, "  EXECUTABLE_IMAGE" if chars & 0x0002 else "",
                                                "  RELOCS_STRIPPED" if chars & 0x0001 else "")),
           ("linker", "%d.%02d" % (pe[opt + 2], pe[opt + 3])), ("timeDateStamp", "0x%08X" % ts),
           ("addressOfEntryPoint", "0x%X" % entry), ("baseOfCode", "0x%X" % base_code), ("imageBase", "0x%X" % img_base),
           ("sectionAlignment", "0x%X" % salign), ("fileAlignment", "0x%X" % falign),
           ("sizeOfImage", "0x%X" % size_img), ("sizeOfHeaders", "0x%X" % size_hdr),
           ("subsystem", "%d (%s)" % (subsys, SUBSYSTEMS.get(subsys, "?"))),
           ("dllCharacteristics", "0x%04X" % dllchars), ("osVersion", "%d.%02d" % (maj_os, min_os)),
           ("stack reserve/commit", "0x%X / 0x%X" % (stack_res, stack_com)),
           ("heap reserve/commit", "0x%X / 0x%X" % (heap_res, heap_com))]
    for i, (rva, size) in enumerate(dirs):
        out.append(("dataDirectory[%s]" % DIR_NAMES[i], "rva 0x%X size 0x%X" % (rva, size) if (rva or size) else "-"))
    st = opt + optsz
    sects = []
    for i in range(nsec):
        sn, vs, va, rs, rp = struct.unpack_from("<8sIIII", pe, st + 40 * i)
        fl = struct.unpack_from("<I", pe, st + 40 * i + 36)[0]
        sects.append((sn.rstrip(b"\0").decode("latin1"), vs, va, rs, rp, fl))
    return out, sects


def code_references(pe, sects, pylib):
    """-> (instructions, {target rva: [positions]}): capstone linear sweep of the code sections."""
    sys.path.insert(0, pylib)
    import capstone
    from capstone import x86_const
    cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    cs.detail, cs.skipdata = True, True
    insns, refs = [], {}
    for sn, vs, va, rs, rp, fl in sects:
        if fl & 0x20000000:
            insns += list(cs.disasm(pe[rp:rp + rs], va))
    for pos, insn in enumerate(insns):
        if insn.id == 0:                                         # .byte data skipped by the sweep
            continue
        for op in insn.operands:
            if op.type == x86_const.X86_OP_MEM and op.mem.base == x86_const.X86_REG_RIP:
                refs.setdefault(insn.address + insn.size + op.mem.disp, []).append(pos)
    return insns, refs


def rva_to_offset(sects, rva):
    for sn, vs, va, rs, rp, fl in sects:
        if va <= rva < va + max(vs, rs):
            return rp + (rva - va)
    return None


def is_code(sects, off):
    return any(rp <= off < rp + rs and fl & 0x20000000 for sn, vs, va, rs, rp, fl in sects)


def analyze(fdir, tmods, dmods, pylib):
    own = fdir.split(os.sep)[-1]
    hdr = open(os.path.join(fdir, "header.bin"), "rb").read()
    body = open(os.path.join(fdir, "body.bin"), "rb").read()
    print("=" * 110)
    print("FILE %s" % own)
    print("  FFS: guid %s  type 0x%02X  attrs 0x%02X  state 0x%02X  size 0x%X  header-checksum %02X (valid: %s)  data-checksum 0x%02X"
          % (uuid.UUID(bytes_le=bytes(hdr[0:16])), hdr[0x12], hdr[0x13], hdr[0x17],
             hdr[0x14] | (hdr[0x15] << 8) | (hdr[0x16] << 16), hdr[0x10], rb.ffs_header_checksum(hdr) == hdr[0x10], hdr[0x11]))
    print("  header bytes: %s" % hdr.hex())
    top, secs = expand(body)
    for s in top:
        extra = ""
        if s["type"] == 0x02:
            d = s["data"]
            extra = "  %s, data offset %d, compressed payload %d bytes" % (
                LZMA_SECTION_GUIDS[str(uuid.UUID(bytes_le=bytes(d[4:20])))], struct.unpack_from("<H", d, 20)[0],
                len(d) - struct.unpack_from("<H", d, 20)[0])
        print("  top section type 0x%02X size 0x%X pad %d%s" % (s["type"], s["size"], s["pad"], extra))
    for s in secs:
        note = ""
        if s["type"] == 0x02:
            note = "  (GUID %s)" % uuid.UUID(bytes_le=bytes(s["data"][4:20]))
        print("  effective section type 0x%02X size 0x%X pad %d%s" % (s["type"], s["size"], s["pad"], note))
    for s in secs:
        d = s["data"][4:]
        if s["type"] == 0x13:                                   # DEPEX
            print("  DEPEX: %s" % d.hex())
            i, expr = 0, []
            while i < len(d):
                op = d[i]
                if op == 2:
                    gs = str(uuid.UUID(bytes_le=bytes(d[i + 1:i + 17])))
                    where = occurrences(tmods, bytes(d[i + 1:i + 17]))
                    expr.append("PUSH(%s%s)" % (KNOWN.get(gs, gs), "" if where else " --NOT IN TARGET--"))
                    i += 17
                else:
                    expr.append(DEPEX_OPS.get(op, "op%02X" % op))
                    i += 1
                    if op == 8:
                        break
            print("         %s" % " ".join(expr))
        elif s["type"] == 0x15:
            print("  UI: %r" % d.decode("utf-16-le", "replace").rstrip("\0"))
        elif s["type"] == 0x14:
            print("  VERSION: %d.%02d %r" % (d[0], d[1], d[2:].decode("utf-16-le", "replace").rstrip("\0")))
    pe = [s["data"][4:] for s in secs if s["type"] == 0x10]
    assert len(pe) == 1, "expected one PE32 section"
    pe = pe[0]
    info, sects = pe_info(pe)
    print("  PE32: %d bytes" % len(pe))
    for k, v in info:
        print("    %-24s %s" % (k, v))
    for sn, vs, va, rs, rp, fl in sects:
        kind = "code" if fl & 0x20000000 else ("data" if sn.startswith(".data") or fl & 0xC0000000 == 0xC0000000 else "rdata")
        print("    section %-8s vsize 0x%-5X vaddr 0x%-5X rawsize 0x%-5X rawptr 0x%-5X flags 0x%08X  %s" % (sn, vs, va, rs, rp, fl, kind))
    insns, refs = code_references(pe, sects, pylib) if pylib else ([], {})
    print("  GUIDs referenced: 16-byte objects at %d RIP-relative data addresses (code -> data)%s"
          % (len(refs), "" if pylib else "  [no --pylib: 8-byte aligned windows of the data sections instead]"))
    seen = set()
    if pylib:
        candidates = [(r, [p for p in refs[r]], "code") for r in sorted(refs) if rva_to_offset(sects, r) is not None]
    else:
        candidates = [(i, [], "align8") for sn, vs, va, rs, rp, fl in sects if not fl & 0x20000000
                      for i in range(rp, rp + min(vs, rs) - 15, 8)]
    for rva, positions, how in candidates:
        off = rva_to_offset(sects, rva)
        w = bytes(pe[off:off + 16])
        if w in seen or is_code(sects, off):
            continue
        g = str(uuid.UUID(bytes_le=w))
        t = occurrences(tmods, w)
        d = occurrences(dmods, w, ignore=own)
        if t or d or g in KNOWN:
            seen.add(w)
            print("    rva 0x%04X %-5s %s  %-42s target: %s | donor: %s"
                  % (rva, how, g, KNOWN.get(g, ""), t[:4] or "NOT FOUND", d[:4] or "-"))
            if positions and not t:
                for pos in positions[:2]:                         # unknown to the target: show how it is used
                    print("        reference at 0x%X:" % insns[pos].address)
                    for k in range(max(0, pos - 2), min(len(insns), pos + 7)):
                        mark = ">>" if k == pos else "  "
                        print("          %s %04X: %-8s %s" % (mark, insns[k].address, insns[k].mnemonic, insns[k].op_str))
    print("  PE32 sha256: %s" % hashlib.sha256(pe).hexdigest())


def main():
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:]
    pos, opts, i = [], {}, 0
    while i < len(args):
        if args[i] in ("--donor-dump", "--pylib"):
            opts[args[i]], i = args[i + 1], i + 2
        else:
            pos.append(args[i])
            i += 1
    assert "--donor-dump" in opts and len(pos) >= 2, __doc__
    tdump, fdirs = pos[0], pos[1:]
    ddump, pylib = opts["--donor-dump"], opts.get("--pylib")
    tmods, dmods = load_modules(tdump), load_modules(ddump)
    print("%d target module bodies, %d donor module bodies loaded" % (len(tmods), len(dmods)))
    for fd in fdirs:
        analyze(fd, tmods, dmods, pylib)


if __name__ == "__main__":
    main()
