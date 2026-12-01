"""Print UTF-16LE strings around each occurrence of a pattern in a file.
usage: utf16_context.py <file> <hex_offset> <bytes_before> <bytes_after> [<hex_offset> <bytes_before> <bytes_after> ...]
Output is ASCII-only so it survives any console codepage.
"""
import sys


def strings(data, lo, hi):
    out, cur, start = [], [], None
    for i in range(lo - (lo % 2), hi - 1, 2):
        ch = data[i:i + 2]
        if ch == b"\x00\x00":
            if cur:
                out.append((start, b"".join(cur)))
            cur, start = [], None
        else:
            if start is None:
                start = i
            cur.append(ch)
    if cur:
        out.append((start, b"".join(cur)))
    return out


def main():
    path = sys.argv[1]
    data = open(path, "rb").read()
    args = sys.argv[2:]
    for k in range(0, len(args), 3):
        hit, before, after = int(args[k], 16), int(args[k + 1]), int(args[k + 2])
        lo, hi = max(0, hit - before), min(len(data), hit + after)
        print(f"=========== hit at 0x{hit:X}")
        for off, raw in strings(data, lo, hi):
            try:
                s = raw.decode("utf-16-le")
            except UnicodeDecodeError:
                continue
            if len(s) >= 3 and all(c.isprintable() or c == " " for c in s):
                print(f"0x{off:06X}  {ascii(s)}")


if __name__ == "__main__":
    main()
