"""Build the modified PE32 section bodies for the GA-B85M-D3H (rev 1.0/1.1/1.2) F15 Above-4G mod.

usage: build_mod.py <mods_dir> <out_dir>
  <mods_dir>  holds the ORIGINAL PE32 bodies: PciBus.efi PciHostBridge.efi NBPEI.efi Runtime.efi
  <out_dir>   receives the modified PE32 bodies and patch_manifest.json

Every edit first asserts the exact original bytes, so the script refuses to run on any
firmware other than the one it was derived from.

EXPERIMENTAL: derived by static reverse engineering; never executed on real hardware.
"""
import json
import os
import struct
import sys

# FFS GUIDs of the modules (as used by UEFIReplace)
G = {
    "PciBus": "3C1DE39F-D207-408A-AACC-731CFB7F1DD7",
    "PciHostBridge": "8D6756B9-E55E-4D6A-A3A5-5E4D72DDF772",
    "NBPEI": "79AA6086-035A-4AD9-A89A-A6D5AA27F0E2",
    "Runtime": "CBC59C4A-383A-41EB-A8EE-4498AEA567E4",
}

# Bytes that must exist at the start of each original PE32 (guards against wrong input).
EXPECTED_SIZE = {"PciBus": 0xDA20, "PciHostBridge": 0x2B40, "NBPEI": 0x4520, "Runtime": 0x11940}

# Above-4G MMIO region registered with the DXE core: [64 GB, 512 GB)
MMIO_BASE = 0x1000000000
MMIO_LEN = 0x7000000000
MMIO_MAX = 0x7FFFFFFFFF  # 512 GB - 1, top-down allocation limit for large PMEM64 windows
BIG = 0x100000000        # a PMEM64 window of 4 GB or more goes above 4G

manifest = []


def rel32(target, next_instr):
    return struct.pack("<i", target - next_instr)


def replace_once(buf, off, old, new, module, what):
    """Replace bytes at a fixed offset after asserting the original content."""
    assert buf[off:off + len(old)] == old, f"{module} @0x{off:X}: expected {old.hex()}, found {bytes(buf[off:off + len(old)]).hex()}"
    assert len(old) == len(new)
    buf[off:off + len(new)] = new
    manifest.append(dict(module=module, offset=hex(off), before=old.hex(), after=new.hex(), what=what))


def replace_all_pattern(buf, find, repl, module, what, expect):
    """ReBarUEFI-style pattern replacement; every occurrence must be replaced."""
    hits, start = [], 0
    while True:
        i = buf.find(find, start)
        if i < 0:
            break
        hits.append(i)
        start = i + 1
    assert len(hits) == expect, f"{module}: pattern {find.hex()} found {len(hits)}x, expected {expect}"
    assert len(find) == len(repl)
    for i in hits:
        buf[i:i + len(repl)] = repl
        manifest.append(dict(module=module, offset=hex(i), before=find.hex(), after=repl.hex(), what=what))


def build_stubs():
    """Hand-assembled position-independent code appended to PciHostBridge.

    stub_init (RVA 0x2B40): gDS->AddMemorySpace(EfiGcdMemoryTypeMmIo, 64GB, 448GB, 0),
                             then the displaced `call 0x2494` and jump back to 0x13F3.
    stub_p4   (RVA 0x2B80): exact 3-way dispatch of the original code for every index i
                             i == 3        -> 0x924, [rsp+0x70] untouched (as before)
                             i == 4 (PMEM64): entry.Len > 0xFFFFFFFF -> [rsp+0x70] = MMIO_MAX, then 0x924
                                              otherwise [rsp+0x70] untouched, then 0x924
                             i >= 5        -> 0x9B5 (skipped, as before)
    stub_attr (RVA 0x2BE0): runs after a window has been allocated; performs the displaced
                             `mov rax, [rsp+0x70]` (the allocated base) and, when that base is
                             at or above 4 GB, calls gDS->SetMemorySpaceAttributes(Base, Len, EFI_MEMORY_UC)
                             so the firmware page tables map the window uncached (the stock page tables
                             only cover up to the top of the installed RAM). Stock never reaches this
                             with a base >= 4 GB, so for the stock behaviour it is a pure pass-through.
    """
    S_INIT, S_P4, S_ATTR = 0x2B40, 0x2B80, 0x2BE0
    GDS_SLOT = 0x2970       # PciHostBridge .data slot holding gDS
    EFI_MEMORY_UC = 0x8000000000000000
    code = bytearray()

    # ---- stub_init: only rax, rcx, rdx, r8, r9 are touched (all volatile); the stack is balanced ----
    code += b"\x48\xba" + struct.pack("<Q", MMIO_BASE)                  # mov rdx, MMIO_BASE   (BaseAddress)
    code += b"\x49\xb8" + struct.pack("<Q", MMIO_LEN)                   # mov r8, MMIO_LEN    (Length)
    code += b"\x45\x33\xc9"                   # xor r9d, r9d                      -> Capabilities = 0
    code += b"\x6a\x03\x59"                   # push 3 ; pop rcx                  -> GcdMemoryType = MmIo (3)
    code += b"\x48\x8b\x05" + rel32(GDS_SLOT, S_INIT + len(code) + 7)   # mov rax, [rip+gDS]
    code += b"\xff\x50\x18"                   # call qword ptr [rax+0x18]         -> AddMemorySpace
    code += b"\xe8" + rel32(0x2494, S_INIT + len(code) + 5)             # call 0x2494 (displaced)
    code += b"\xe9" + rel32(0x13F3, S_INIT + len(code) + 5)             # jmp 0x13F3
    assert len(code) <= S_P4 - S_INIT, "stub_init overflows into stub_p4"
    code += b"\xcc" * (S_P4 - S_INIT - len(code))

    # ---- stub_p4 (len(code) is measured from S_INIT) ----
    assert len(code) == S_P4 - S_INIT, "stub_init padding did not land on stub_p4"
    code += b"\x83\xff\x03"                   # 0x00 cmp edi, 3
    code += b"\x74\x0f"                       # 0x03 je  0x14 (i == 3 -> original path)
    code += b"\x83\xff\x04"                   # 0x05 cmp edi, 4
    code += b"\x75\x24"                       # 0x08 jne 0x2E (i >= 5 -> 0x9B5)
    code += b"\xb8\xff\xff\xff\xff"           # 0x0A mov eax, 0xFFFFFFFF
    code += b"\x49\x39\xc6"                   # 0x0F cmp r14, rax                  -> r14 = entry.Len
    code += b"\x77\x05"                       # 0x12 ja  0x19
    code += b"\xe9" + rel32(0x924, S_INIT + len(code) + 5)                # 0x14 jmp 0x924
    code += b"\xc7\x44\x24\x70" + struct.pack("<I", MMIO_MAX & 0xFFFFFFFF)   # 0x19 mov dword [rsp+0x70], low dword of MMIO_MAX
    code += b"\xc7\x44\x24\x74" + struct.pack("<I", MMIO_MAX >> 32)         # 0x21 mov dword [rsp+0x74], high dword of MMIO_MAX
    code += b"\xe9" + rel32(0x924, S_INIT + len(code) + 5)                # 0x29 jmp 0x924
    code += b"\xe9" + rel32(0x9B5, S_INIT + len(code) + 5)                # 0x2E jmp 0x9B5
    assert len(code) - (S_P4 - S_INIT) == 0x33, hex(len(code) - (S_P4 - S_INIT))
    code += b"\xcc" * (S_ATTR - S_INIT - len(code))

    # ---- stub_attr: entered from 0x9A1; r14 = entry.Len, [rsp+0x70] = allocated base ----
    assert len(code) == S_ATTR - S_INIT, "padding did not land on stub_attr"
    code += b"\x48\x8b\x44\x24\x70"                   # 0x00 mov rax, [rsp+0x70]   (displaced instruction)
    code += b"\x49\x89\xc3"                           # 0x05 mov r11, rax
    code += b"\x48\xc1\xe8\x20"                       # 0x08 shr rax, 32
    je_pos = len(code)                                # 0x0C
    code += b"\x74\x00"                               # je <restore>              (disp filled in below)
    code += b"\x4c\x89\xd9"                           # mov rcx, r11               (BaseAddress)
    code += b"\x4c\x89\xf2"                           # mov rdx, r14               (Length)
    code += b"\x49\xb8" + struct.pack("<Q", EFI_MEMORY_UC)                 # mov r8, EFI_MEMORY_UC
    code += b"\x48\x8b\x05" + rel32(GDS_SLOT, S_INIT + len(code) + 7)      # mov rax, [rip+gDS]
    code += b"\xff\x50\x40"                           # call qword ptr [rax+0x40]  -> SetMemorySpaceAttributes
    restore = len(code)
    code[je_pos + 1] = restore - (je_pos + 2)         # base below 4 GB: nothing to map, skip the call
    code += b"\x4c\x89\xd8"                           # mov rax, r11               (result of the displaced instruction)
    code += b"\xe9" + rel32(0x9A6, S_INIT + len(code) + 5)                 # jmp 0x9A6
    # SectionAlignment and FileAlignment are both 0x20 in this image: keep the grown section a multiple of it.
    code += b"\xcc" * (-len(code) % 0x20)
    return bytes(code), S_INIT, S_P4, S_ATTR


def patch_pcihostbridge(buf):
    m = "PciHostBridge"
    # ReBarUEFI patches.txt | Remove 4GB limit for PciRootBridgeIo.Mem (Mem.Read @0x174A, Mem.Write @0x17F1)
    replace_all_pattern(buf, bytes.fromhex("493B4C24C0771B"), bytes.fromhex("66906690669090"), m,
                        "PciRootBridgeIo.Mem.Read: drop 'end address > 4GB' rejection (ReBarUEFI)", 1)
    replace_all_pattern(buf, bytes.fromhex("493B4C24C0771C"), bytes.fromhex("66906690669090"), m,
                        "PciRootBridgeIo.Mem.Write: drop 'end address > 4GB' rejection (ReBarUEFI)", 1)
    # SubmitResources: accept windows of 4 GB and larger
    replace_once(buf, 0xF64, bytes.fromhex("73BB"), bytes.fromhex("6690"), m,
                 "SubmitResources: drop 'window length >= 4GB' rejection")
    # Phase-4 allocation: every index except 1 and 2 now goes through stub_p4, which reproduces the
    # original dispatch exactly (3 -> 0x924, 4 -> conditional ceiling, >=5 -> 0x9B5).
    code, s_init, s_p4, s_attr = build_stubs()
    old = bytes.fromhex("83FF047E19E9A5000000")
    new = b"\xe9" + rel32(s_p4, 0x90B) + b"\x90" * 5
    replace_once(buf, 0x906, old, new, m, "AllocateMemoryWindow: PMEM64 window >= 4GB uses the above-4G region")
    # After a successful allocation: map the window in the firmware page tables when it sits at or above 4 GB
    replace_once(buf, 0x9A1, bytes.fromhex("488B442470"), b"\xe9" + rel32(s_attr, 0x9A6), m,
                 "map an allocated window >= 4GB via gDS->SetMemorySpaceAttributes(Base, Len, EFI_MEMORY_UC)")
    # Init: call stub_init right after the stock (sub-4G) AddMemorySpace; stub performs the displaced call
    replace_once(buf, 0x13EE, bytes.fromhex("E8A1100000"), b"\xe9" + rel32(s_init, 0x13F3), m,
                 "Init: register the above-4G MMIO region via gDS->AddMemorySpace")

    # Grow the last section so it contains the appended code.
    e = struct.unpack_from("<I", buf, 0x3C)[0]
    nsec, optsz = struct.unpack_from("<H", buf, e + 6)[0], struct.unpack_from("<H", buf, e + 20)[0]
    opt = e + 24
    st = opt + optsz
    i = nsec - 1
    name, vs, va, rs, rp = struct.unpack_from("<8sIIII", buf, st + 40 * i)
    assert (va, vs, rs, rp) == (0x29C0, 0x180, 0x180, 0x29C0), (hex(va), hex(vs), hex(rs), hex(rp))
    assert len(buf) == rp + rs == 0x2B40
    assert struct.unpack_from("<I", buf, opt + 0x38)[0] == 0x2B40, "SizeOfImage"
    sh = st + 40 * i
    assert struct.unpack_from("<IIII", buf, sh + 8) == (0x180, 0x29C0, 0x180, 0x29C0), "last section header"
    struct.pack_into("<I", buf, sh + 8, vs + len(code))        # VirtualSize
    struct.pack_into("<I", buf, sh + 16, rs + len(code))       # SizeOfRawData
    struct.pack_into("<I", buf, sh + 36, 0x60000020)           # Characteristics: CODE | EXECUTE | READ
    struct.pack_into("<I", buf, opt + 0x38, 0x2B40 + len(code))  # SizeOfImage
    buf += code
    manifest.append(dict(module=m, offset="0x2B40", before="", after=code.hex(),
                         what="appended code (last section grown to 0x%X bytes, SizeOfImage 0x%X)"
                              % (0x180 + len(code), 0x2B40 + len(code))))


def patch_pcibus(buf):
    m = "PciBus"
    # ReBarUEFI patches.txt | Remove <16GB BAR size limit (Sandy/Ivy Bridge/Haswell/Broadwell)
    replace_all_pattern(buf, bytes.fromhex("B8FFFFFFFF030000004C3B"), bytes.fromhex("B8FFFFFFFFFFFFFF004C3B"), m,
                        "do not strip BARs of devices whose 64-bit BAR total is >= 16GB (limit -> 64TB) (ReBarUEFI)", 1)
    # ReBarUEFI's HswUSB3.txt (XHCI forced to a 32-bit BAR) is deliberately NOT applied: in this design only
    # prefetchable windows of 4 GB and more go above 4G, so every other 64-bit BAR stays where the stock puts it.


def patch_nbpei(buf):
    m = "NBPEI"
    # ReBarUEFI HswAbove4G.txt | Correct EFI_HOB_TYPE_CPU SizeOfMemorySpace from 36-bit to 39-bit (512GB)
    replace_all_pattern(buf, bytes.fromhex("8B45FCC64008248B45FCC6400910"), bytes.fromhex("8B45FCC64008278B45FCC6400910"), m,
                        "CPU HOB SizeOfMemorySpace 36 -> 39 bits so 512GB of physical space is usable (ReBarUEFI)", 1)


def patch_runtime(buf):
    m = "Runtime"
    # ReBarUEFI patches.txt | Remove 4GB limit for CpuIo2 (CpuIo.Mem.Read @0x8512, CpuIo.Mem.Write @0x85EE)
    replace_all_pattern(buf, bytes.fromhex("B9FFFFFFFF490FAFC14903C0483BC1776C"),
                        bytes.fromhex("6690669090490FAFC14903C06690906690"), m,
                        "CpuIo.Mem access: drop 'end address > 4GB' rejection (ReBarUEFI)", 2)


def main():
    mods, out = sys.argv[1], sys.argv[2]
    os.makedirs(out, exist_ok=True)
    for name, fn in (("PciBus", patch_pcibus), ("PciHostBridge", patch_pcihostbridge),
                     ("NBPEI", patch_nbpei), ("Runtime", patch_runtime)):
        data = bytearray(open(os.path.join(mods, name + ".efi"), "rb").read())
        assert len(data) == EXPECTED_SIZE[name], f"{name}: size 0x{len(data):X}"
        fn(data)
        with open(os.path.join(out, G[name] + ".efi"), "wb") as fh:
            fh.write(data)
        print(f"{name:14} 0x{len(data):X} bytes  {sum(1 for p in manifest if p['module'] == name)} edits")
    with open(os.path.join(out, "patch_manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=1)


if __name__ == "__main__":
    main()
