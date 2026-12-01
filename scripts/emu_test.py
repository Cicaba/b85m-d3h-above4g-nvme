"""Execute the hand-written stubs of the Above-4G mod in the Unicorn CPU emulator.

usage: emu_test.py <pylib_dir> <orig_PciHostBridge.efi> <mod_PciHostBridge.efi>

The PciHostBridge PE32 is loaded the way the DXE core loads images (headers + each
section's raw data at its RVA), then the two patched code paths are executed. The
ORIGINAL module is run through the same tests as a control, so the expected stock
behaviour is pinned down and compared against the modified one.

  init stub    : starts at RVA 0x13EE, must register exactly one
                 AddMemorySpace(3, 64GB, 448GB, 0) through a fake gDS table (modified only),
                 then land on RVA 0x13F3 with the stack and every callee-saved register unchanged.
  phase-4 stub : starts at RVA 0x901 with the loop index in edi, must reproduce the original
                 dispatch for every index and only change [rsp+0x70] for a PMEM64 window >= 4GB.
"""
import struct
import sys


def uq(b):
    return struct.unpack("<Q", bytes(b))[0]

X86 = None
UNI = None


def load_pe(uc, base, data):
    e = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, e + 6)[0]
    optsz = struct.unpack_from("<H", data, e + 20)[0]
    sizeimg, sizehdr = struct.unpack_from("<II", data, e + 24 + 0x38)
    uc.mem_map(base, (sizeimg + 0xFFF) & ~0xFFF)
    uc.mem_write(base, data[:sizehdr])
    st = e + 24 + optsz
    for i in range(nsec):
        _name, vs, va, rs, rp = struct.unpack_from("<8sIIII", data, st + 40 * i)
        uc.mem_write(base + va, data[rp:rp + rs])
    return sizeimg


def q(v):
    return struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF)


def reg(uc, name):
    return uc.reg_read(getattr(X86, "UC_X86_REG_" + name))


def setreg(uc, name, v):
    uc.reg_write(getattr(X86, "UC_X86_REG_" + name), v)


def new_machine(unicorn, data):
    BASE, STACK, GDS, FAKE = 0x100000, 0x200000, 0x300000, 0x400000
    uc = unicorn.Uc(unicorn.UC_ARCH_X86, unicorn.UC_MODE_64)
    sizeimg = load_pe(uc, BASE, data)
    uc.mem_map(STACK, 0x10000)
    uc.mem_map(GDS, 0x1000)
    uc.mem_map(FAKE, 0x1000)
    uc.mem_write(FAKE, b"\xC3")                       # fake AddMemorySpace: just return
    uc.mem_write(GDS + 0x18, q(FAKE))
    uc.mem_write(BASE + 0x2970, q(GDS))
    return uc, dict(BASE=BASE, STACK=STACK, GDS=GDS, FAKE=FAKE, SIZEIMG=sizeimg, RSP=STACK + 0x8000)


def run(uc, m, start, stops):
    """Execute until RIP hits one of `stops`; returns the AddMemorySpace calls observed."""
    calls = []

    def on_code(uc_, address, _size, _ud):
        if address == m["FAKE"]:
            rsp = reg(uc_, "RSP")
            calls.append(dict(rcx=reg(uc_, "RCX"), rdx=reg(uc_, "RDX"), r8=reg(uc_, "R8"), r9=reg(uc_, "R9"),
                              ret=struct.unpack("<Q", bytes(uc_.mem_read(rsp, 8)))[0], rsp_mod_16=rsp % 16))
        if address in stops:
            uc_.emu_stop()
    uc.hook_add(UNI.UC_HOOK_CODE, on_code)
    uc.emu_start(start, m["BASE"] + m["SIZEIMG"], count=100000)
    return calls


def test_init(unicorn, data, is_mod):
    uc, m = new_machine(unicorn, data)
    saved = {"RBX": 0x1111111111111111, "RBP": 0xC0000000, "RDI": 0x2222222222222222, "RSI": 0x3333333333333333,
             "R12": 0x60, "R13": 0xFC000000, "R14": 2, "R15": 0x4444444444444444}
    for k, v in saved.items():
        setreg(uc, k, v)
    setreg(uc, "RSP", m["RSP"])
    uc.mem_write(m["RSP"] - 0x100, b"\xA5" * 0x100)   # garbage in the shadow space and below
    calls = run(uc, m, m["BASE"] + 0x13EE, {m["BASE"] + 0x13F3})
    intact = all(reg(uc, k) == v for k, v in saved.items()) and reg(uc, "RSP") == m["RSP"]
    want = [dict(rcx=3, rdx=0x1000000000, r8=0x7000000000, r9=0, ret=m["BASE"] + 0x2B64, rsp_mod_16=8)] if is_mod else []
    ok = intact and calls == want and reg(uc, "RIP") == m["BASE"] + 0x13F3
    print(f"  init path ({'modified' if is_mod else 'original'}): AddMemorySpace calls={len(calls)} "
          f"args_ok={calls == want} callee-saved+rsp intact={intact} eax_after=0x{reg(uc, 'EAX'):X} -> {'PASS' if ok else 'FAIL'}")
    if calls and calls != want:
        print("     got:", calls)
    return ok


def test_init_tail(unicorn, data, is_mod):
    """Run the whole tail of the init function from RVA 0x13C7: the stock sub-4G registration,
    then (modified only) the above-4G registration, then the displaced cpuid helper."""
    uc, m = new_machine(unicorn, data)
    uc.mem_map(0xF8000000, 0x1000)                            # host bridge register window read by helper 0x2458
    uc.mem_write(0xF8000060, struct.pack("<I", 0xF0000000))   # PCIEXBAR base -> sub-4G hole = [TOLUD, 0xF0000000)
    TOLUD = 0xD0000000
    saved = {"RBX": 0x1111111111111111, "RBP": TOLUD, "RDI": 0x2222222222222222, "RSI": 0x3333333333333333,
             "R12": 0x60, "R13": 0xFC000000, "R14": 2, "R15": 0x4444444444444444}
    for k, v in saved.items():
        setreg(uc, k, v)
    setreg(uc, "RSP", m["RSP"])
    uc.mem_write(m["RSP"] - 0x100, b"\xA5" * 0x100)
    calls = run(uc, m, m["BASE"] + 0x13C7, {m["BASE"] + 0x13F3})
    stock = dict(rcx=3, rdx=TOLUD, r8=0xF0000000 - TOLUD, r9=0, ret=m["BASE"] + 0x13EE, rsp_mod_16=8)
    mine = dict(rcx=3, rdx=0x1000000000, r8=0x7000000000, r9=0, ret=m["BASE"] + 0x2B64, rsp_mod_16=8)
    want = [stock, mine] if is_mod else [stock]
    intact = all(reg(uc, k) == v for k, v in saved.items()) and reg(uc, "RSP") == m["RSP"]
    ok = calls == want and intact and reg(uc, "RIP") == m["BASE"] + 0x13F3 and reg(uc, "EAX") == 0x306C0
    print(f"  init tail ({'modified' if is_mod else 'original'}): AddMemorySpace calls={len(calls)} args+order ok={calls == want} "
          f"callee-saved+rsp intact={intact} eax=0x{reg(uc, 'EAX'):X} -> {'PASS' if ok else 'FAIL'}")
    if calls != want:
        print("     got:", calls)
    return ok


def test_phase4(unicorn, data, is_mod):
    uc, m = new_machine(unicorn, data)
    top = 0x7FFFFFFFFF if is_mod else "stale"
    cases = [  # (index, entry.Len, expected [rsp+0x70], expected landing RVA)
        (1, 0x10000000, "stale", 0x910),   # MEM32: branches to 0x910 (ceiling 4GB-1 written there, unchanged)
        (2, 0x10000000, "stale", 0x910),   # MEM64 below 4GB: branches to 0x910, unchanged
        (3, 0x10000000, "stale", 0x924),   # PMEM32: ceiling = previous result
        (4, 0x10000000, "stale", 0x924),   # PMEM64 under 4GB: ceiling = previous result
        (4, 0x100000000, top, 0x924),      # PMEM64 of exactly 4GB
        (4, 0x400000000, top, 0x924),      # PMEM64 of 16GB
        (4, 0x800000000, top, 0x924),      # PMEM64 of 32GB
        (5, 0x100, "stale", 0x9B5),        # bus entry: skipped
        (6, 0x100, "stale", 0x9B5),
    ]
    all_ok = True
    for idx, length, want_slot, want_rva in cases:
        setreg(uc, "RSP", m["RSP"])
        setreg(uc, "RDI", idx)
        setreg(uc, "R14", length)
        uc.mem_write(m["RSP"] + 0x70, q(0xDEADBEEFDEADBEEF))
        run(uc, m, m["BASE"] + 0x901, {m["BASE"] + 0x910, m["BASE"] + 0x924, m["BASE"] + 0x9B5})
        rip = reg(uc, "RIP") - m["BASE"]
        slot = struct.unpack("<Q", bytes(uc.mem_read(m["RSP"] + 0x70, 8)))[0]
        got = "stale" if slot == 0xDEADBEEFDEADBEEF else slot
        ok = rip == want_rva and got == want_slot and reg(uc, "RSP") == m["RSP"]
        all_ok = all_ok and ok
        show = lambda v: v if v == "stale" else hex(v)  # noqa: E731
        print(f"  i={idx} len=0x{length:X}: -> 0x{rip:X} [rsp+0x70]={show(got)}  "
              f"(want 0x{want_rva:X}, {show(want_slot)}) {'PASS' if ok else 'FAIL'}")
    return all_ok


def test_attr(unicorn, data, is_mod):
    """Run the code right after a successful window allocation (RVA 0x9A1 -> 0x9A6).
    Stock: no gDS call. Modified: exactly one gDS->SetMemorySpaceAttributes(Base, Len, EFI_MEMORY_UC)
    when the allocated base is at or above 4 GB, none otherwise; in both cases rax == base on exit."""
    uc, m = new_machine(unicorn, data)
    fake2 = m["FAKE"] + 0x10
    uc.mem_write(fake2, b"\xC3")
    uc.mem_write(m["GDS"] + 0x40, q(fake2))
    m["FAKE"] = fake2
    ENTRY = 0x700000                                   # writable stand-in for the root bridge resource entry (rbx)
    uc.mem_map(ENTRY, 0x1000)
    cases = [(0x00000000D0000000, 0x10000000, False),   # low MMIO window: stock behaviour
             (0x00000000FFFFFFF0, 0x10, False),         # just below 4 GB
             (0x0000000100000000, 0x100000000, True),   # exactly 4 GB
             (0x0000007000000000, 0x1000000000, True),  # a 64 GB window at 448 GB
             (0x00007FFFF0000000, 0x400000000, True)]   # a 32 GB window right under the ceiling
    all_ok = True
    for base, length, want_call in cases:
        setreg(uc, "RSP", m["RSP"])
        uc.mem_write(m["RSP"] - 0x40, b"\xA5" * 0x40)          # garbage in the shadow space
        uc.mem_write(m["RSP"] + 0x70, q(base))
        setreg(uc, "R14", length)
        setreg(uc, "RBX", ENTRY)
        uc.mem_write(ENTRY, b"\x00" * 0x28)
        calls = run(uc, m, m["BASE"] + 0x9A1, {m["BASE"] + 0x9A6})
        want = ([dict(rcx=base, rdx=length, r8=0x8000000000000000, r9=0, ret=m["BASE"] + 0x2C08, rsp_mod_16=8)]
                if want_call and is_mod else [])
        ok = (reg(uc, "RIP") == m["BASE"] + 0x9A6 and reg(uc, "RAX") == base and reg(uc, "RSP") == m["RSP"]
              and reg(uc, "R14") == length and reg(uc, "RBX") == ENTRY and calls == want
              and bytes(uc.mem_read(ENTRY, 0x28)) == b"\x00" * 0x28)
        all_ok = all_ok and ok
        print(f"  base=0x{base:012X} len=0x{length:X}: -> 0x{reg(uc, 'RIP') - m['BASE']:X} rax=0x{reg(uc, 'RAX'):X} "
              f"gDS calls={len(calls)} (want {len(want)}) {'PASS' if ok else 'FAIL'}")
        if calls != want:
            print("     got:", calls)
    return all_ok


def test_submit(unicorn, data, is_mod):
    """Call SubmitResources with a 16 GB PMEM64 window. Stock rejects it (EFI_INVALID_PARAMETER);
    the modified one must record it on the root bridge's 4th entry exactly like a small window."""
    uc, m = new_machine(unicorn, data)
    HOST, ROOT, RES = 0x600000, 0x601000, 0x602000
    uc.mem_map(HOST, 0x10000)
    THIS, HANDLE = HOST + 0x30, ROOT + 0x18
    uc.mem_write(HOST + 0x18, q(ROOT + 8) + q(ROOT + 8))          # host list head <-> root record
    # root bridge list record lives at ROOT+8: {next, prev, handle}; the 5 resource entries start at ROOT+0x38
    uc.mem_write(ROOT + 0x08, q(HOST + 0x18) + q(HOST + 0x18) + q(HANDLE))
    desc = bytearray()
    desc += bytes.fromhex("8A2B00") + b"\x00" + b"\x00" + b"\x46"      # QWord, memory, flags 0x46 (64-bit prefetchable)
    desc += q(0x40) + q(0) + q(0xFFFFFFFFF) + q(0) + q(0x400000000)     # granularity 64, min 0, max 16G-1, trans 0, len 16G
    desc += b"\x79\x00\x00\x00"                                         # end tag
    uc.mem_write(RES, bytes(desc))
    setreg(uc, "RCX", THIS); setreg(uc, "RDX", HANDLE); setreg(uc, "R8", RES)
    setreg(uc, "RSP", m["RSP"])
    uc.emu_start(m["BASE"] + 0xEEC, m["BASE"] + 0xF3A, count=100000)   # stop at the function's ret
    status = reg(uc, "RAX")
    # resource entry k sits at ROOT+0x40+0x28*k as {Base, Length, Alignment, Status}; entry 4 = ROOT+0xE0
    e_base = uq(uc.mem_read(ROOT + 0xE0, 8)); e_len = uq(uc.mem_read(ROOT + 0xE8, 8))
    e_align = uq(uc.mem_read(ROOT + 0xF0, 8)); e_status = uq(uc.mem_read(ROOT + 0xF8, 8)) & 0xFFFFFFFF
    dirty = uq(uc.mem_read(HOST + 0x28, 8))
    if is_mod:
        ok = (status == 0 and e_len == 0x400000000 and e_align == 0xFFFFFFFFF and e_status == 1
              and e_base == 0 and dirty & 0xFF == 1)
    else:
        ok = status == 0x8000000000000002 and e_len == 0
    print(f"  SubmitResources 16GB PMEM64 ({'modified' if is_mod else 'original'}): status=0x{status:X} entry4.len=0x{e_len:X} "
          f"align=0x{e_align:X} status={e_status} -> {'PASS' if ok else 'FAIL'}")
    return ok


def main():
    global X86, UNI
    pylib, orig, mod = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.path.insert(0, pylib)
    import unicorn
    from unicorn import x86_const
    X86 = x86_const
    UNI = unicorn
    d_mod, d_org = open(mod, "rb").read(), open(orig, "rb").read()
    ok = True
    for label, blob, is_mod in (("ORIGINAL", d_org, False), ("MODIFIED", d_mod, True)):
        print(f"== {label} PciHostBridge")
        ok &= test_phase4(unicorn, blob, is_mod)
        ok &= test_init(unicorn, blob, is_mod)
        ok &= test_init_tail(unicorn, blob, is_mod)
        ok &= test_submit(unicorn, blob, is_mod)
        ok &= test_attr(unicorn, blob, is_mod)
    print("RESULT:", "ALL PASS" if ok else "FAILURES")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
