"""Compare two compiled AML files semantically by diffing their disassembled token streams.

usage: aml_semantic_diff.py <iasl_dir> <aml_a> <aml_b> <report.txt> [ignore_tokens_file]

`iasl -l <aml>` writes a mixed ASL/AML listing. All byte-listing lines are dropped and the
remaining ASL text is tokenised, so formatting, line wrapping and package-length encodings no
longer matter. What is left is a diff of what the same disassembler makes of the two tables.
Lines starting with `External (` are reported separately (declarations only, no code).
"""
import difflib
import os
import re
import shutil
import subprocess
import sys
import tempfile

BYTE_LINE = re.compile(r"^\s*[0-9A-F]{4,6}:\s")          # leftmost column of the mixed listing = byte dump
SKIP = re.compile(r"^\s*(/\*|\*|//|$)")
TOKEN = re.compile(r"0x[0-9A-Fa-f]+|\d+|\"[^\"]*\"|[A-Za-z_][A-Za-z0-9_]*|[(){}<>=!+\-*/%&|^~,.\[\]]")
LINE_COMMENT = re.compile(r"//.*$")
PATH_COMMENT = re.compile(r"/\*\s*([\\^A-Za-z0-9_.]+)\s*\*/")    # disassembler's resolved object path


def listing_tokens(iasl, aml):
    tmp = tempfile.mkdtemp(prefix="amllst_")
    try:
        shutil.copy(aml, os.path.join(tmp, "t.aml"))
        subprocess.run([os.path.join(iasl, "iasl.exe"), "-l", "t.aml"], cwd=tmp, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        text = open(os.path.join(tmp, "t.dsl"), encoding="utf-8", errors="replace").read()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    code, exts = [], []
    for ln in text.split("\n"):
        if BYTE_LINE.match(ln) or SKIP.match(ln):
            continue
        body = LINE_COMMENT.sub("", ln)
        body = "@".join(PATH_COMMENT.split(body))   # resolved-path comments become @ token separators
        if not body.strip():
            continue
        if re.match(r"^\s*DefinitionBlock", ln):
            continue  # header (length/OEM/compiler IDs legitimately differ)
        (exts if ln.lstrip().startswith("External (") else code).extend(
            t for t in TOKEN.findall(body) if t != "@")
    return code, exts


def main():
    iasl, a, b, report = sys.argv[1:5]
    ta, ea = listing_tokens(iasl, a)
    tb, eb = listing_tokens(iasl, b)
    sm = difflib.SequenceMatcher(None, ta, tb, autojunk=False)
    changes = [(tag, i1, i2, j1, j2) for tag, i1, i2, j1, j2 in sm.get_opcodes() if tag != "equal"]
    lines = ["code tokens: %s=%d  %s=%d   external declarations: %d vs %d" % (os.path.basename(a), len(ta), os.path.basename(b), len(tb), len(ea), len(eb)),
             "code differences (non-equal opcode runs): %d" % len(changes)]
    ctx = " ".join
    for tag, i1, i2, j1, j2 in changes:
        before = ctx(ta[max(0, i1 - 12):i1])
        after = ctx(ta[i2:i2 + 12])
        lines.append("\n[%s] ... %s  [[ %s -> %s ]]  %s ..." % (tag, before, ctx(ta[i1:i2]) or "(nothing)", ctx(tb[j1:j2]) or "(nothing)", after))
    open(report, "w", encoding="utf-8").write("\n".join(lines) + "\n")
    print("\n".join(lines)[:6000])
    print("\nfull report: %s" % report)


if __name__ == "__main__":
    main()
