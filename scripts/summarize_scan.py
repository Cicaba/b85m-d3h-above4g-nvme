"""Summarize a scan_patterns.py output: group hits by file (last path components) and pattern.
usage: summarize_scan.py <scan_output.txt> [path_components_to_show]
"""
import collections
import sys


def main():
    path = sys.argv[1]
    depth = int(sys.argv[2]) if len(sys.argv) > 2 else 3
    counter = collections.Counter()
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.rstrip("\n").split("\t")
            if len(parts) < 3:
                continue
            comps = parts[0].replace("\\", "/").split("/")
            counter[("/".join(comps[-depth:]), parts[2])] += 1
    for (name, pattern), count in sorted(counter.items()):
        print(count, name, "|", pattern)


if __name__ == "__main__":
    main()
