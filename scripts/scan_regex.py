"""Scan files under a directory for a byte regular expression.
usage: scan_regex.py <root> <regex> [<regex> ...]
Each regex is matched against raw bytes (use b'..' style escapes, e.g. b'\x48\xc1[\xe8-\xef]\x27').
"""
import os, re, sys
root, pats = sys.argv[1], [re.compile(p.encode("latin1").decode("unicode_escape").encode("latin1")) for p in sys.argv[2:]]
for dp, _, fn in os.walk(root):
    for f in fn:
        p = os.path.join(dp, f)
        try: d = open(p, "rb").read()
        except OSError: continue
        for i, rx in enumerate(pats):
            hits = [m.start() for m in rx.finditer(d)]
            if hits:
                parts = p.replace("\\", "/").split("/")
                print("pat%d  %-26s %s  hits=%d  first=%s" % (i, parts[-3][:26], parts[-4][:14], len(hits), ",".join(hex(h) for h in hits[:4])))
