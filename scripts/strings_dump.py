"""Dump ASCII and UTF-16LE strings with offsets from a binary file.
usage: strings_dump.py <file> [min_ascii_len] [min_utf16_len]
Output is ASCII-only so it survives any console codepage.
"""
import sys


def main():
    path = sys.argv[1]
    min_a = int(sys.argv[2]) if len(sys.argv) > 2 else 5
    min_u = int(sys.argv[3]) if len(sys.argv) > 3 else 4
    data = open(path, "rb").read()
    print(f"# size {len(data)} (0x{len(data):X})")
    print("# --- ASCII strings")
    start = None
    for i in range(len(data) + 1):
        ok = i < len(data) and (0x20 <= data[i] <= 0x7E)
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            if i - start >= min_a:
                print(f"A 0x{start:06X}  {data[start:i].decode('ascii')}")
            start = None
    print("# --- UTF-16LE strings")
    start = None
    for i in range(0, len(data) + 1, 2):
        ok = i + 1 < len(data) and 0x20 <= data[i] <= 0x7E and data[i + 1] == 0
        if ok and start is None:
            start = i
        elif not ok and start is not None:
            n = (i - start) // 2
            if n >= min_u:
                print(f"U 0x{start:06X}  {data[start:i].decode('utf-16-le')}")
            start = None


if __name__ == "__main__":
    main()
