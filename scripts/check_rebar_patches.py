"""Check which ReBarUEFI UEFIPatch patterns match modules extracted from a BIOS.

usage: check_rebar_patches.py <mods_dir> <patches.txt> [<patches.txt> ...]
<mods_dir> must contain <ModuleGuid>.efi files (PE32 section bodies).
UEFIPatch pattern syntax supported here: "GUID type P:HEX:HEX" where '.' matches any byte.
"""
import os
import sys


def parse_patches(path):
    patches = []
    with open(path, encoding="utf-8", errors="replace") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) < 3 or parts[1] != "10" or not parts[2].startswith("P:"):
                continue
            find_hex, _, repl_hex = parts[2][2:].partition(":")
            patches.append((parts[0].lower(), find_hex, repl_hex))
    return patches


def to_bytes(hex_str):
    out = bytearray()
    for i in range(0, len(hex_str) - 1, 2):
        pair = hex_str[i:i + 2]
        if pair == "..":
            out.append(0)  # wildcard placeholder
        else:
            out.append(int(pair, 16))
    return bytes(out)


def find_with_wildcards(data, needle, wild_mask):
    hits = []
    start = 0
    while True:
        idx = data.find(needle, start)
        if idx < 0:
            break
        hits.append(idx)
        start = idx + 1
    if not wild_mask:
        return hits
    return [h for h in hits if all(not m or data[h + k] == n for k, (n, m) in enumerate(zip(needle, wild_mask)))]


def main():
    mods_dir, patch_files = sys.argv[1], sys.argv[2:]
    modules = {}
    for name in os.listdir(mods_dir):
        if name.lower().endswith(".efi"):
            modules[name[:-4].lower()] = os.path.join(mods_dir, name)
    for pf in patch_files:
        print(f"===== {os.path.basename(pf)}")
        for guid, find_hex, _ in parse_patches(pf):
            path = modules.get(guid)
            if path is None:
                print(f"  [no module] {guid}  pattern[:40]={find_hex[:40]}")
                continue
            data = open(path, "rb").read()
            first = find_hex.split("...")[0]
            needle = to_bytes(first)
            mask = [1 if first[i:i + 2] == ".." else 0 for i in range(0, len(first) - 1, 2)]
            hits = find_with_wildcards(data, needle, mask)
            print(f"  {'MATCH' if hits else 'no   '} {guid}  offsets={[hex(h) for h in hits[:8]]}  pattern[:48]={find_hex[:48]}")


if __name__ == "__main__":
    main()
