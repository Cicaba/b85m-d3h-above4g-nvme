"""Scan every file under a directory tree for byte patterns.

usage: scan_patterns.py <root> <enc>:<text> [<enc>:<text> ...]
  enc is a Python codec name, e.g. ascii, utf-16-le
Prints one line per hit: <relative path> TAB <hex offset> TAB <pattern>
"""
import os
import sys


def main():
    root = sys.argv[1]
    compiled = []
    for arg in sys.argv[2:]:
        enc, _, text = arg.partition(":")
        if enc == "hex":  # hex:<bytes, e.g. 8A 2B 00>
            needle = bytes.fromhex("".join(text.split()))
        else:
            needle = text.encode(enc)
        compiled.append((needle, arg))

    if os.path.isfile(root):
        walk = [(os.path.dirname(root) or ".", [], [os.path.basename(root)])]
    else:
        walk = os.walk(root)
    for dirpath, _, filenames in walk:
        for name in filenames:
            path = os.path.join(dirpath, name)
            try:
                with open(path, "rb") as fh:
                    data = fh.read()
            except OSError:
                continue
            for needle, label in compiled:
                start = 0
                while True:
                    idx = data.find(needle, start)
                    if idx < 0:
                        break
                    rel = os.path.relpath(path, root)
                    print(f"{rel}\t0x{idx:X}\t{label}")
                    start = idx + 1


if __name__ == "__main__":
    main()
