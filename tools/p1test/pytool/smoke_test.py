#!/usr/bin/env python3
"""Smoke test for dex.py: build a small class, round-trip via androguard."""
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from dex import (Dex, ClassDef, MethodDef, ACC_PUBLIC, ACC_STATIC,
                 verify_roundtrip)


def build_sample() -> bytes:
    d = Dex()

    cls = ClassDef("Lcom/matepadair/p1test/Smoke;",
                   "Ljava/lang/Object;")

    # fields
    cls.instance_fields.append(("mText", "Ljava/lang/String;", ACC_PUBLIC))
    cls.instance_fields.append(("mCount", "I", ACC_PUBLIC))

    # <init>()V
    cls.direct.append(MethodDef(
        "<init>", "V", [], ACC_PUBLIC,
        [
            ("insn", "invoke-direct", ("meth", "Ljava/lang/Object;", "<init>",
                                       "V", []), ["p0"]),
            ("insn", "const/4", "v0", 0),
            ("insn", "iput", "v0", "p0",
             ("field", "Lcom/matepadair/p1test/Smoke;", "mCount", "I")),
            ("insn", "return-void"),
        ],
        regs=4))

    # static hex-ish helper with loop + branch + try
    insns = [
        ("label", "start"),
        ("insn", "new-instance", "v0",
         ("type", "Ljava/lang/StringBuilder;")),
        ("insn", "invoke-direct", ("meth", "Ljava/lang/StringBuilder;",
                                   "<init>", "V", []), ["v0"]),
        ("insn", "const/4", "v1", 0),
        ("label", "loop"),
        ("insn", "const/16", "v2", 5),
        ("insn", "if-ge", "v1", "v2", ("lab", "done")),
        ("insn", "const-string", "v4", ("str", "x")),
        ("insn", "invoke-virtual",
         ("meth", "Ljava/lang/StringBuilder;", "append",
          "Ljava/lang/StringBuilder;", ["Ljava/lang/String;"]),
         ["v0", "v4"]),
        ("insn", "add-int/lit8", "v1", "v1", 1),
        ("insn", "goto", ("lab", "loop")),
        ("label", "done"),
        ("insn", "move-result-object", "v3"),  # will be removed below
        ("insn", "return-object", "v3"),
    ]
    # drop stray move-result (no invoke right before label sequence)
    insns = [i for i in insns if i != ("insn", "move-result-object", "v3")]
    # insert proper move-result after append
    out = []
    for i in insns:
        out.append(i)
        if i[0] == "insn" and i[1] == "invoke-virtual":
            pass  # append returns StringBuilder; we don't need it
    # toString then return
    final = []
    for i in out:
        final.append(i)
    # rebuild: after 'done' label do toString + return
    final = [i for i in final if not (
        i[0] == "insn" and i[1] == "return-object")]
    # find 'done' and splice
    idx = final.index(("label", "done"))
    final[idx + 1:idx + 1] = [
        ("insn", "invoke-virtual",
         ("meth", "Ljava/lang/StringBuilder;", "toString",
          "Ljava/lang/String;", []), ["v0"]),
        ("insn", "move-result-object", "v3"),
        ("insn", "return-object", "v3"),
    ]

    cls.virtual.append(MethodDef(
        "buildText", "Ljava/lang/String;", [], ACC_PUBLIC,
        final, regs=6))

    # method with try/catch
    tc = [
        ("label", "try_start"),
        ("insn", "new-instance", "v0", ("type", "Ljava/io/File;")),
        ("insn", "const-string", "v1", ("str", "/no/such/file")),
        ("insn", "invoke-direct",
         ("meth", "Ljava/io/File;", "<init>", "V",
          ["Ljava/lang/String;"]), ["v0", "v1"]),
        ("insn", "invoke-virtual",
         ("meth", "Ljava/io/File;", "exists", "Z", []), ["v0"]),
        ("insn", "move-result", "v2"),
        ("label", "try_end"),
        ("insn", "return", "v2"),
        ("label", "handler"),
        ("insn", "move-exception", "v3"),
        ("insn", "const/4", "v4", 0),
        ("insn", "return", "v4"),
    ]
    cls.virtual.append(MethodDef(
        "probe", "Z", [], ACC_PUBLIC, tc, regs=6,
        catches=("try_start", "try_end",
                 [("Ljava/lang/Exception;", "handler")])))

    d.add_class(cls)
    return d.dumps()


def main():
    data = build_sample()
    path = "/tmp/smoke.dex"
    with open(path, "wb") as f:
        f.write(data)
    print(f"smoke.dex written: {len(data)} bytes")
    ncls, nins = verify_roundtrip(
        data, expected_substrings=["buildText", "probe", "/no/such/file"])
    print(f"ROUNDTRIP OK: {ncls} class(es), {nins} instructions decoded")
    return 0


if __name__ == "__main__":
    sys.exit(main())
