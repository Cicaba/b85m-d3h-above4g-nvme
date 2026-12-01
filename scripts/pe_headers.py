"""Dump PE header fields relevant to appending a section. usage: pe_headers.py <pe_file>"""
import struct, sys
d = open(sys.argv[1], 'rb').read()
e = struct.unpack_from('<I', d, 0x3C)[0]
assert d[e:e+4] == b'PE\0\0', "not a PE"
machine, nsec, ts, symp, nsym, optsz, chars = struct.unpack_from('<HHIIIHH', d, e + 4)
opt = e + 24
magic = struct.unpack_from('<H', d, opt)[0]
entry, basecode = struct.unpack_from('<II', d, opt + 0x10)
if magic == 0x20B:
    imgbase, secalign, filealign = struct.unpack_from('<QII', d, opt + 0x18)
    sizeimg, sizehdr, chksum, subsys, dllchar = struct.unpack_from('<IIIHH', d, opt + 0x38)
    nrva = struct.unpack_from('<I', d, opt + 0x6C)[0]; dd = opt + 0x70
else:
    basedata, imgbase, secalign, filealign = struct.unpack_from('<IIII', d, opt + 0x18)
    sizeimg, sizehdr, chksum, subsys, dllchar = struct.unpack_from('<IIIHH', d, opt + 0x38)
    nrva = struct.unpack_from('<I', d, opt + 0x5C)[0]; dd = opt + 0x60
print(f"e_lfanew=0x{e:X} machine=0x{machine:X} nsec={nsec} optsz=0x{optsz:X} chars=0x{chars:X}")
print(f"magic=0x{magic:X} entry=0x{entry:X} imgbase=0x{imgbase:X} secalign=0x{secalign:X} filealign=0x{filealign:X}")
print(f"sizeimage=0x{sizeimg:X} sizeheaders=0x{sizehdr:X} checksum=0x{chksum:X} subsystem={subsys} dllchar=0x{dllchar:X} nrva={nrva}")
names = ['Export','Import','Resource','Exception','Security','BaseReloc','Debug','Arch','GlobalPtr','TLS','LoadConfig','BoundImport','IAT','DelayImport','CLR','Reserved']
for i in range(nrva):
    a, s = struct.unpack_from('<II', d, dd + 8*i)
    if a or s: print(f"  DataDir[{i}] {names[i]:12} rva=0x{a:X} size=0x{s:X}")
st = opt + optsz
raws = []
for i in range(nsec):
    name, vs, va, rs, rp, prel, pln, nrel, nln, ch = struct.unpack_from('<8sIIIIIIHHI', d, st + 40*i)
    raws.append(rp)
    print(f"  sec[{i}] {name.rstrip(b'\0').decode():8} va=0x{va:X} vsize=0x{vs:X} raw=0x{rp:X} rsize=0x{rs:X} chars=0x{ch:08X}")
tbl_end = st + 40*nsec
first_raw = min(raws)
gap = d[tbl_end:first_raw]
print(f"  section table ends=0x{tbl_end:X} first raw=0x{first_raw:X} gap={len(gap)} bytes, all zero={not any(gap)}")
print(f"  file size=0x{len(d):X}")
