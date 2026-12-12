"""DEX source for com.matepadair.p1test MainActivity (P1 test app).

Single synchronous Activity: onCreate builds the UI, runs all tests
inline (selftest + XFRM SA canary via assets/p1canary), shows PASS/FAIL
on screen, writes p1-test-report.txt and logcat tag P1TEST.

Encoding notes (verified by dex.py roundtrip):
  - branch targets are signed code-unit deltas from the branch address
  - invoke 35c: [op, (A<<4)|G, idx_lo, idx_hi, (D<<4)|C, (F<<4)|E]
  - aget-byte/aput-byte mask sign extension manually (const/16 255 + and-int)
  - params are addressed p0.. after locals (base = regs - ins_size)
  - 35c/22c/22t/11n/12x registers are 4-bit NIBBLES (max v15): keep
    regs<=16 for instance methods so p0<=v15, locals<=v14 (dex.py
    encode raises otherwise - v19 silently truncated to v3 on device)
"""

import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from dex import (Dex, ClassDef, MethodDef, ACC_PUBLIC, ACC_STATIC,
                 ACC_PRIVATE, ACC_CONSTRUCTOR)


def split_desc(d: str):
    """'(ILjava/lang/String;)V' -> ('V', ['I', 'Ljava/lang/String;'])"""
    inner = d[d.index("(") + 1:d.index(")")]
    ret = d[d.index(")") + 1:]
    params, i = [], 0
    while i < len(inner):
        j = i + 1 if inner[i] == "[" else i
        if inner[j] == "L":
            j = inner.index(";", j) + 1
        else:
            j += 1
        params.append(inner[i:j])
        i = j
    return ret, params


def _adapt(insns):
    """Convert appdef's compact tuples to dex.py MethodDef form.

    - ("invoke-x", (junk, owner, name, desc, regs))
        -> ("insn", "invoke-x", ("meth", owner, name, ret, params), regs)
    - ("if-xx", reg, lab) / ("goto", lab) -> insn-tagged
    - iget/iput with 2 operands get the implicit receiver p0 inserted
      (all field accesses here live in instance methods)
    - invoke arity is validated against the descriptor
    """
    out = []
    for it in insns:
        if it[0] == "label":
            out.append(it)
            continue
        if it[0] == "insn":
            op = it[1]
            if op in ("iget", "iget-object", "iget-boolean", "iget-wide",
                      "iput", "iput-object", "iput-boolean",
                      "iput-wide") and len(it) == 4:
                out.append(("insn", op, it[2], "p0", it[3]))
                continue
            out.append(it)
            continue
        if it[0] in ("invoke-direct", "invoke-virtual", "invoke-static",
                     "invoke-super", "invoke-interface"):
            _, (_junk, owner, name, desc, regs) = it
            ret, params = split_desc(desc)
            want = len(params) + (0 if it[0] == "invoke-static" else 1)
            if len(regs) != want:
                raise AssertionError(
                    "%s %s.%s arity: regs=%r want=%d"
                    % (it[0], owner, name, regs, want))
            out.append(("insn", it[0],
                        ("meth", owner, name, ret, params), list(regs)))
            continue
        if it[0] in ("if-eqz", "if-nez", "if-eq", "if-ne", "if-ge",
                     "if-gt", "if-le", "if-ltz", "if-gtz", "if-gez",
                     "if-lez"):
            out.append(("insn", it[0]) + tuple(it[1:]))
            continue
        if it[0] == "goto":
            out.append(("insn", "goto", it[1]))
            continue
        if it[0] in ("return-void", "return", "return-object", "return-wide",
                     "return-boolean"):
            out.append(("insn",) + it)
            continue
        raise ValueError("unhandled insns item: %r" % (it,))
    return out

PKG_CLS = "Lcom/matepadair/p1test/MainActivity;"
# Guncel build'in PR numarasi - ekranda gorunur, screenshot'tan surum
# dogrulamasi yapilir (her yeni PR'da artirin!)
BUILD_TAG = "#17"
ACT = "Landroid/app/Activity;"
SB = "Ljava/lang/StringBuilder;"
F_SB = (PKG_CLS, "mSb", SB)
F_TV = (PKG_CLS, "mTv", "Landroid/widget/TextView;")
F_VERDICT = (PKG_CLS, "mVerdict", "Ljava/lang/String;")
FILE_OUTPUT_STREAM = "Ljava/io/FileOutputStream;"

# field operand tuples MUST carry the "field" tag (dex._resolve indexes 1..3)
F_SB = ("field", PKG_CLS, "mSb", SB)
F_TV = ("field", PKG_CLS, "mTv", "Landroid/widget/TextView;")
F_VERDICT = ("field", PKG_CLS, "mVerdict", "Ljava/lang/String;")


def _sb_append():
    # overloads used via explicit field-style refs
    return [
        ("SB.append_str", (PKG_CLS and SB, "append",
                           "(Ljava/lang/String;)Ljava/lang/StringBuilder;")),
        ("SB.append_int", (SB, "append",
                           "(I)Ljava/lang/StringBuilder;")),
        ("SB.append_char", (SB, "append",
                            "(C)Ljava/lang/StringBuilder;")),
        ("SB.append_obj", (SB, "append",
                           "(Ljava/lang/Object;)Ljava/lang/StringBuilder;")),
    ]


def build_activity():
    d = Dex()
    cls = ClassDef(PKG_CLS, ACT)

    # instance alanlar class_data'da DEKLARE edilmeli - yoksa iget/iput
    # cozumleme NoSuchFieldError / VerifyError ile coker (alpha-0.1 dersi)
    cls.instance_fields.append(("mSb", SB, ACC_PRIVATE))
    cls.instance_fields.append(("mTv", "Landroid/widget/TextView;",
                                ACC_PRIVATE))
    cls.instance_fields.append(("mVerdict", "Ljava/lang/String;",
                                ACC_PRIVATE))

    def add_method(name, params, regs, ins_size=None, base=None,
                   static=False, insns=(), catches=None):
        ret, pl = split_desc(params)
        access = ACC_PUBLIC | (ACC_CONSTRUCTOR if name == "<init>" else 0)
        m = MethodDef(name, ret, pl, access, _adapt(list(insns)),
                      regs=regs, is_static=static, catches=catches)
        if static or name == "<init>":
            cls.direct.append(m)
        else:
            cls.virtual.append(m)

    cls.add_method = add_method

    # ---------- <init>()V  regs=4, ins=1, p0=v3
    cls.add_method(
        name="<init>", params="()V", regs=4, ins_size=1, base=3,
        insns=[
            ("invoke-direct", ("p0", "Landroid/app/Activity;", "<init>",
                               "()V", ["p0"])),
            ("return-void",),
        ])

    # ---------- onCreate(Bundle)V  regs=16, ins=2, p0=v14 p1=v15
    cls.add_method(
        name="onCreate", params="(Landroid/os/Bundle;)V", regs=16, ins_size=2,
        base=14,
        insns=[
            # super.onCreate(savedInstanceState) - zorunlu (SuperNotCalled)
            ("invoke-super", ("p0", ACT, "onCreate",
                              "(Landroid/os/Bundle;)V", ["p0", "p1"])),
            # root = new LinearLayout(this); orientation VERTICAL
            ("insn", "new-instance", "v0",
             ("type", "Landroid/widget/LinearLayout;")),
            ("invoke-direct", ("v0", "Landroid/widget/LinearLayout;",
                               "<init>", "(Landroid/content/Context;)V",
                               ["v0", "p0"])),
            ("insn", "const/4", "v1", 1),
            ("invoke-virtual", ("v0", "Landroid/widget/LinearLayout;",
                                "setOrientation", "(I)V", ["v0", "v1"])),
            # ScrollView: rapor ekrana sigmiyor - tum icerik kaydirilabilir
            ("insn", "new-instance", "v9",
             ("type", "Landroid/widget/ScrollView;")),
            ("invoke-direct", ("v9", "Landroid/widget/ScrollView;",
                               "<init>", "(Landroid/content/Context;)V",
                               ["v9", "p0"])),
            ("invoke-virtual", ("v9", "Landroid/widget/ScrollView;",
                                "addView", "(Landroid/view/View;)V",
                                ["v9", "v0"])),
            # title
            ("insn", "new-instance", "v2", ("type", "Landroid/widget/TextView;")),
            ("invoke-direct", ("v2", "Landroid/widget/TextView;", "<init>",
                               "(Landroid/content/Context;)V", ["v2", "p0"])),
            ("insn", "const-string", "v3",
             ("str", "DirtyFrag Legacy - P1 Test (alpha 0.1 %s)" % BUILD_TAG)),
            ("invoke-virtual", ("v2", "Landroid/widget/TextView;", "setText",
                                "(Ljava/lang/CharSequence;)V", ["v2", "v3"])),
            ("invoke-virtual", ("v0", "Landroid/widget/LinearLayout;",
                                "addView", "(Landroid/view/View;)V",
                                ["v0", "v2"])),
            # info = Build.MODEL + " | API " + SDK_INT + " | " + os.version
            ("insn", "new-instance", "v4", ("type", SB)),
            ("invoke-direct", ("v4", SB, "<init>", "()V", ["v4"])),
            ("insn", "sget-object", "v5",
             ("field", "Landroid/os/Build;", "MODEL", "Ljava/lang/String;")),
            ("invoke-virtual", ("v4", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v4", "v5"])),
            ("insn", "const-string", "v5", ("str", " | API ")),
            ("invoke-virtual", ("v4", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v4", "v5"])),
            ("insn", "sget", "v6",
             ("field", "Landroid/os/Build$VERSION;", "SDK_INT", "I")),
            ("invoke-virtual", ("v4", SB, "append",
                                "(I)Ljava/lang/StringBuilder;", ["v4", "v6"])),
            ("insn", "const-string", "v5", ("str", " | ")),
            ("invoke-virtual", ("v4", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v4", "v5"])),
            ("insn", "const-string", "v5", ("str", "os.version")),
            ("invoke-static", ("v5", "Ljava/lang/System;", "getProperty",
                               "(Ljava/lang/String;)Ljava/lang/String;",
                               ["v5"])),
            ("insn", "move-result-object", "v5"),
            ("invoke-virtual", ("v4", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v4", "v5"])),
            ("invoke-virtual", ("v4", SB, "toString", "()Ljava/lang/String;",
                                ["v4"])),
            ("insn", "move-result-object", "v5"),
            ("insn", "new-instance", "v7", ("type", "Landroid/widget/TextView;")),
            ("invoke-direct", ("v7", "Landroid/widget/TextView;", "<init>",
                               "(Landroid/content/Context;)V", ["v7", "p0"])),
            ("invoke-virtual", ("v7", "Landroid/widget/TextView;", "setText",
                                "(Ljava/lang/CharSequence;)V", ["v7", "v5"])),
            ("invoke-virtual", ("v0", "Landroid/widget/LinearLayout;",
                                "addView", "(Landroid/view/View;)V",
                                ["v0", "v7"])),
            # fields
            ("insn", "new-instance", "v4", ("type", SB)),
            ("invoke-direct", ("v4", SB, "<init>", "()V", ["v4"])),
            ("insn", "iput-object", "v4", F_SB),
            ("insn", "new-instance", "v8", ("type", "Landroid/widget/TextView;")),
            ("invoke-direct", ("v8", "Landroid/widget/TextView;", "<init>",
                               "(Landroid/content/Context;)V", ["v8", "p0"])),
            ("insn", "iput-object", "v8", F_TV),
            ("insn", "const-string", "v5", ("str", "Baslatiliyor...")),
            ("invoke-virtual", ("v8", "Landroid/widget/TextView;", "setText",
                                "(Ljava/lang/CharSequence;)V", ["v8", "v5"])),
            ("invoke-virtual", ("v0", "Landroid/widget/LinearLayout;",
                                "addView", "(Landroid/view/View;)V",
                                ["v0", "v8"])),
            # setContentView(scroll) - root LinearLayout scroll'un icinde
            ("invoke-virtual", ("p0", ACT, "setContentView",
                                "(Landroid/view/View;)V", ["p0", "v9"])),
            ("invoke-virtual", ("p0", PKG_CLS, "runAll", "()V", ["p0"])),
            ("return-void",),
        ])

    # ---------- runAll()V  regs=16, ins=1, p0=v15  (35c nibble: p0<=v15!)
    cls.add_method(
        name="runAll", params="()V", regs=16, ins_size=1, base=15,
        insns=[
            ("insn", "const-string", "v0",
             ("str", "=== P1 TEST RAPORU (alpha 0.1 %s) ===\n" % BUILD_TAG)),
            ("invoke-virtual", ("p0", PKG_CLS, "show",
                                "(Ljava/lang/String;)V", ["p0", "v0"])),
            # device line
            ("insn", "new-instance", "v1", ("type", SB)),
            ("invoke-direct", ("v1", SB, "<init>", "()V", ["v1"])),
            ("insn", "sget-object", "v2",
             ("field", "Landroid/os/Build;", "MODEL", "Ljava/lang/String;")),
            ("invoke-virtual", ("v1", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v1", "v2"])),
            ("insn", "const-string", "v2", ("str", " | API ")),
            ("invoke-virtual", ("v1", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v1", "v2"])),
            ("insn", "sget", "v3",
             ("field", "Landroid/os/Build$VERSION;", "SDK_INT", "I")),
            ("invoke-virtual", ("v1", SB, "append",
                                "(I)Ljava/lang/StringBuilder;", ["v1", "v3"])),
            ("insn", "const-string", "v2", ("str", " | ")),
            ("invoke-virtual", ("v1", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v1", "v2"])),
            ("insn", "const-string", "v2", ("str", "os.version")),
            ("invoke-static", ("v2", "Ljava/lang/System;", "getProperty",
                               "(Ljava/lang/String;)Ljava/lang/String;",
                               ["v2"])),
            ("insn", "move-result-object", "v3"),
            ("invoke-virtual", ("v1", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v1", "v3"])),
            ("invoke-virtual", ("v1", SB, "toString", "()Ljava/lang/String;",
                                ["v1"])),
            ("insn", "move-result-object", "v2"),
            ("invoke-virtual", ("p0", PKG_CLS, "show",
                                "(Ljava/lang/String;)V", ["p0", "v2"])),
            # bin path: assets/p1canary -> filesDir (ABI'siz, SELinux guvenli)
            ("invoke-virtual", ("p0", PKG_CLS, "prepareBinary",
                                "()Ljava/lang/String;", ["p0"])),
            ("insn", "move-result-object", "v2"),
            ("insn", "new-instance", "v3", ("type", "Ljava/io/File;")),
            ("invoke-direct", ("v3", "Ljava/io/File;", "<init>",
                               "(Ljava/lang/String;)V", ["v3", "v2"])),
            # [1] selftest
            ("insn", "const/4", "v8", 2),
            ("insn", "new-array", "v4", "v8", ("type", "[Ljava/lang/String;")),
            ("insn", "const/4", "v5", 0),
            ("invoke-virtual", ("v3", "Ljava/io/File;", "getAbsolutePath",
                                "()Ljava/lang/String;", ["v3"])),
            ("insn", "move-result-object", "v6"),
            ("insn", "aput-object", "v6", "v4", "v5"),
            ("insn", "const/4", "v5", 1),
            ("insn", "const-string", "v6", ("str", "--selftest")),
            ("insn", "aput-object", "v6", "v4", "v5"),
            ("invoke-static", ("v4", PKG_CLS, "runCmd",
                               "([Ljava/lang/String;)Ljava/lang/String;",
                               ["v4"])),
            ("insn", "move-result-object", "v4"),
            ("insn", "new-instance", "v5", ("type", SB)),
            ("invoke-direct", ("v5", SB, "<init>", "()V", ["v5"])),
            ("insn", "const-string", "v6", ("str", "[1] selftest:\n")),
            ("invoke-virtual", ("v5", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v5", "v6"])),
            ("invoke-virtual", ("v5", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v5", "v4"])),
            ("invoke-virtual", ("v5", SB, "toString", "()Ljava/lang/String;",
                                ["v5"])),
            ("insn", "move-result-object", "v4"),
            ("invoke-virtual", ("p0", PKG_CLS, "show",
                                "(Ljava/lang/String;)V", ["p0", "v4"])),
            # [2] SA canary
            ("invoke-virtual", ("p0", PKG_CLS, "saTest", "()V", ["p0"])),
            ("insn", "iget-object", "v4", F_VERDICT),
            ("insn", "const-string", "v5", ("str", "PASS")),
            ("invoke-virtual", ("v4", "Ljava/lang/String;", "equals",
                                "(Ljava/lang/Object;)Z", ["v4", "v5"])),
            ("insn", "move-result", "v7"),
            ("if-eqz", "v7", ("lab", "fail")),
            ("insn", "const-string", "v4",
             ("str", "SONUC: PASS - cihaz YAZILABILIR (vulnerable)")),
            ("goto", ("lab", "done_verdict")),
            ("label", "fail"),
            ("insn", "const-string", "v4",
             ("str", "SONUC: FAIL - PATCHED veya SA kurulamadi")),
            ("label", "done_verdict"),
            ("invoke-virtual", ("p0", PKG_CLS, "show",
                                "(Ljava/lang/String;)V", ["p0", "v4"])),
            ("invoke-virtual", ("p0", PKG_CLS, "writeReport", "()V", ["p0"])),
            ("return-void",),
        ])

    # ---------- show(String)V  regs=6, ins=2, p0=v4 p1=v5
    cls.add_method(
        name="show", params="(Ljava/lang/String;)V", regs=6, ins_size=2,
        base=4,
        insns=[
            ("insn", "iget-object", "v0", F_SB),
            ("invoke-virtual", ("v0", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v0", "p1"])),
            ("insn", "iget-object", "v1", F_TV),
            ("insn", "iget-object", "v2", F_SB),
            ("invoke-virtual", ("v2", SB, "toString", "()Ljava/lang/String;",
                                ["v2"])),
            ("insn", "move-result-object", "v2"),
            ("invoke-virtual", ("v1", "Landroid/widget/TextView;", "setText",
                                "(Ljava/lang/CharSequence;)V", ["v1", "v2"])),
            ("return-void",),
        ])

    # ---------- runCmd static  regs=16, ins=1, p0=v15  (try/catch)
    cls.add_method(
        name="runCmd", params="([Ljava/lang/String;)Ljava/lang/String;",
        regs=16, ins_size=1, base=15, static=True,
        insns=[
            ("label", "try_start"),
            ("insn", "new-instance", "v0",
             ("type", "Ljava/lang/ProcessBuilder;")),
            ("invoke-direct", ("v0", "Ljava/lang/ProcessBuilder;", "<init>",
                               "([Ljava/lang/String;)V", ["v0", "p0"])),
            ("insn", "const/4", "v1", 1),
            ("invoke-virtual", ("v0", "Ljava/lang/ProcessBuilder;",
                                "redirectErrorStream",
                                "(Z)Ljava/lang/ProcessBuilder;", ["v0", "v1"])),
            ("insn", "move-result-object", "v0"),
            ("invoke-virtual", ("v0", "Ljava/lang/ProcessBuilder;", "start",
                                "()Ljava/lang/Process;", ["v0"])),
            ("insn", "move-result-object", "v1"),
            ("invoke-virtual", ("v1", "Ljava/lang/Process;", "getInputStream",
                                "()Ljava/io/InputStream;", ["v1"])),
            ("insn", "move-result-object", "v2"),
            ("insn", "new-instance", "v3",
             ("type", "Ljava/io/BufferedReader;")),
            ("insn", "new-instance", "v4",
             ("type", "Ljava/io/InputStreamReader;")),
            ("invoke-direct", ("v4", "Ljava/io/InputStreamReader;", "<init>",
                               "(Ljava/io/InputStream;)V", ["v4", "v2"])),
            ("invoke-direct", ("v3", "Ljava/io/BufferedReader;", "<init>",
                               "(Ljava/io/Reader;)V", ["v3", "v4"])),
            ("insn", "new-instance", "v5", ("type", SB)),
            ("invoke-direct", ("v5", SB, "<init>", "()V", ["v5"])),
            ("label", "loop"),
            ("invoke-virtual", ("v3", "Ljava/io/BufferedReader;", "readLine",
                                "()Ljava/lang/String;", ["v3"])),
            ("insn", "move-result-object", "v6"),
            ("if-eqz", "v6", ("lab", "done")),
            ("invoke-virtual", ("v5", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v5", "v6"])),
            ("insn", "const/16", "v7", 10),
            ("invoke-virtual", ("v5", SB, "append",
                                "(C)Ljava/lang/StringBuilder;", ["v5", "v7"])),
            ("goto", ("lab", "loop")),
            ("label", "done"),
            ("invoke-virtual", ("v1", "Ljava/lang/Process;", "waitFor", "()I",
                                ["v1"])),
            ("insn", "move-result", "v7"),
            ("invoke-virtual", ("v3", "Ljava/io/BufferedReader;", "close",
                                "()V", ["v3"])),
            ("invoke-virtual", ("v5", SB, "toString", "()Ljava/lang/String;",
                                ["v5"])),
            ("insn", "move-result-object", "v8"),
            ("label", "try_end"),
            ("return-object", "v8"),
            ("label", "handler"),
            ("insn", "move-exception", "v9"),
            ("insn", "new-instance", "v10", ("type", SB)),
            ("invoke-direct", ("v10", SB, "<init>", "()V", ["v10"])),
            ("insn", "const-string", "v11", ("str", "HATA: ")),
            ("invoke-virtual", ("v10", SB, "append",
                                "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                                ["v10", "v11"])),
            ("invoke-virtual", ("v10", SB, "append",
                                "(Ljava/lang/Object;)Ljava/lang/StringBuilder;",
                                ["v10", "v9"])),
            ("invoke-virtual", ("v10", SB, "toString",
                                "()Ljava/lang/String;", ["v10"])),
            ("insn", "move-result-object", "v11"),
            ("return-object", "v11"),
        ],
        catches=("try_start", "try_end",
                 [("Ljava/lang/Exception;", "handler")]),
    )

    # ---------- saTest()V  regs=26, ins=1, p0=v25  (try/catch Throwable)
    cls.add_method(
        name="saTest", params="()V", regs=16, ins_size=1, base=15,
        insns=_sa_test_insns(),
        catches=("try_start", "try_end",
                 [("Ljava/lang/Throwable;", "handler")]),
    )

    # ---------- writeReport()V  regs=10, ins=1, p0=v9
    cls.add_method(
        name="writeReport", params="()V", regs=10, ins_size=1, base=9,
        insns=[
            ("insn", "const/4", "v0", 0),
            ("invoke-virtual", ("p0", ACT, "getExternalFilesDir",
                                "(Ljava/lang/String;)Ljava/io/File;",
                                ["p0", "v0"])),
            ("insn", "move-result-object", "v1"),
            ("if-nez", "v1", ("lab", "ok")),
            ("invoke-virtual", ("p0", ACT, "getFilesDir",
                                "()Ljava/io/File;", ["p0"])),
            ("insn", "move-result-object", "v1"),
            ("label", "ok"),
            ("insn", "new-instance", "v2", ("type", "Ljava/io/File;")),
            ("insn", "const-string", "v3", ("str", "p1-test-report.txt")),
            ("invoke-direct", ("v2", "Ljava/io/File;", "<init>",
                               "(Ljava/io/File;Ljava/lang/String;)V",
                               ["v2", "v1", "v3"])),
            ("insn", "new-instance", "v4", ("type", FILE_OUTPUT_STREAM)),
            ("invoke-direct", ("v4", FILE_OUTPUT_STREAM, "<init>",
                               "(Ljava/io/File;)V", ["v4", "v2"])),
            ("insn", "iget-object", "v5", F_SB),
            ("invoke-virtual", ("v5", SB, "toString", "()Ljava/lang/String;",
                                ["v5"])),
            ("insn", "move-result-object", "v5"),
            ("insn", "const-string", "v3", ("str", "UTF-8")),
            ("invoke-virtual", ("v5", "Ljava/lang/String;", "getBytes",
                                "(Ljava/lang/String;)[B", ["v5", "v3"])),
            ("insn", "move-result-object", "v5"),
            ("invoke-virtual", ("v4", FILE_OUTPUT_STREAM, "write", "([B)V",
                                ["v4", "v5"])),
            ("invoke-virtual", ("v4", FILE_OUTPUT_STREAM, "close", "()V",
                                ["v4"])),
            ("insn", "const-string", "v3", ("str", "P1TEST")),
            ("insn", "iget-object", "v5", F_SB),
            ("invoke-virtual", ("v5", SB, "toString", "()Ljava/lang/String;",
                                ["v5"])),
            ("insn", "move-result-object", "v5"),
            ("invoke-static", ("v3", "Landroid/util/Log;", "i",
                               "(Ljava/lang/String;Ljava/lang/String;)I",
                               ["v3", "v5"])),
            ("insn", "move-result", "v6"),
            ("return-void",),
        ])

    # ---------- prepareBinary: assets/p1canary -> filesDir, chmod +x
    # (APK'da lib/ yok: kurulumda ABI/extract sorunu yasanmaz; filesDir
    #  app_data_file oldugundan SELinux execute_no_trans izni mevcuttur)
    cls.add_method(
        name="prepareBinary", params="()Ljava/lang/String;", regs=16,
        ins_size=1, base=15,
        insns=[
            ("label", "try_start"),
            ("insn", "new-instance", "v0", ("type", "Ljava/io/File;")),
            ("invoke-virtual", ("p0", ACT, "getFilesDir",
                                "()Ljava/io/File;", ["p0"])),
            ("insn", "move-result-object", "v1"),
            ("insn", "const-string", "v3", ("str", "p1canary")),
            ("invoke-direct", ("v0", "Ljava/io/File;", "<init>",
                               "(Ljava/io/File;Ljava/lang/String;)V",
                               ["v0", "v1", "v3"])),
            # in = getAssets().open("p1canary")
            ("invoke-virtual", ("p0", ACT, "getAssets",
                                "()Landroid/content/res/AssetManager;",
                                ["p0"])),
            ("insn", "move-result-object", "v2"),
            ("invoke-virtual", ("v2", "Landroid/content/res/AssetManager;",
                                "open",
                                "(Ljava/lang/String;)Ljava/io/InputStream;",
                                ["v2", "v3"])),
            ("insn", "move-result-object", "v4"),
            # fos = new FileOutputStream(out)
            ("insn", "new-instance", "v5", ("type", FILE_OUTPUT_STREAM)),
            ("invoke-direct", ("v5", FILE_OUTPUT_STREAM, "<init>",
                               "(Ljava/io/File;)V", ["v5", "v0"])),
            # buf = new byte[4096]; off = 0
            ("insn", "const/16", "v7", 4096),
            ("insn", "new-array", "v6", "v7", ("type", "[B")),
            ("insn", "const/4", "v9", 0),
            ("label", "loop"),
            ("invoke-virtual", ("v4", "Ljava/io/InputStream;", "read",
                                "([B)I", ["v4", "v6"])),
            ("insn", "move-result", "v8"),
            ("if-lez", "v8", ("lab", "done")),
            ("invoke-virtual", ("v5", FILE_OUTPUT_STREAM, "write",
                                "([BII)V", ["v5", "v6", "v9", "v8"])),
            ("goto", ("lab", "loop")),
            ("label", "done"),
            ("invoke-virtual", ("v5", FILE_OUTPUT_STREAM, "close", "()V",
                                ["v5"])),
            ("invoke-virtual", ("v4", "Ljava/io/InputStream;", "close",
                                "()V", ["v4"])),
            # out.setExecutable(true, false)
            ("insn", "const/4", "v8", 1),
            ("invoke-virtual", ("v0", "Ljava/io/File;", "setExecutable",
                                "(ZZ)Z", ["v0", "v8", "v9"])),
            ("insn", "move-result", "v10"),
            ("invoke-virtual", ("v0", "Ljava/io/File;", "getAbsolutePath",
                                "()Ljava/lang/String;", ["v0"])),
            ("insn", "move-result-object", "v11"),
            ("label", "try_end"),
            ("return-object", "v11"),
            ("label", "handler"),
            ("insn", "move-exception", "v12"),
            # bos don -> runCmd "HATA:" basar (crash yok)
            ("insn", "const-string", "v11", ("str", "")),
            ("return-object", "v11"),
        ],
        catches=("try_start", "try_end",
                 [("Ljava/lang/Throwable;", "handler")]),
    )

    # ---------- hex static  regs=14, ins=1, p0=v13
    cls.add_method(
        name="hex", params="([B)Ljava/lang/String;", regs=14, ins_size=1,
        base=13, static=True,
        insns=[
            ("insn", "new-instance", "v0", ("type", SB)),
            ("invoke-direct", ("v0", SB, "<init>", "()V", ["v0"])),
            ("insn", "const-string", "v1", ("str", "0123456789abcdef")),
            ("insn", "const/4", "v2", 0),
            ("label", "loop"),
            ("insn", "array-length", "v3", "p0"),
            ("if-ge", "v2", "v3", ("lab", "done")),
            ("insn", "aget-byte", "v4", "p0", "v2"),
            ("insn", "const/16", "v5", 255),
            ("insn", "and-int", "v4", "v4", "v5"),
            ("insn", "ushr-int/lit8", "v6", "v4", 4),
            ("invoke-virtual", ("v1", "Ljava/lang/String;", "charAt", "(I)C",
                                ["v1", "v6"])),
            ("insn", "move-result", "v6"),
            ("invoke-virtual", ("v0", SB, "append", "(C)Ljava/lang/StringBuilder;",
                                ["v0", "v6"])),
            ("insn", "and-int/lit8", "v6", "v4", 15),
            ("invoke-virtual", ("v1", "Ljava/lang/String;", "charAt", "(I)C",
                                ["v1", "v6"])),
            ("insn", "move-result", "v6"),
            ("invoke-virtual", ("v0", SB, "append", "(C)Ljava/lang/StringBuilder;",
                                ["v0", "v6"])),
            ("insn", "add-int/lit8", "v2", "v2", 1),
            ("goto", ("lab", "loop")),
            ("label", "done"),
            ("invoke-virtual", ("v0", SB, "toString", "()Ljava/lang/String;",
                                ["v0"])),
            ("insn", "move-result-object", "v7"),
            ("return-object", "v7"),
        ])

    d.add_class(cls)
    return d


def _sa_test_insns():
    """The XFRM SA canary flow (see docs/06 protocol). regs=26, p0=v25."""
    IPS = "Landroid/net/IpSecManager;"
    BLD = "Landroid/net/IpSecTransform$Builder;"
    ALG = "Landroid/net/IpSecAlgorithm;"
    # AOSP: SecurityParameterIndex is a NESTED class of IpSecManager
    # (no SecurityParameterIndex.java) - wrong owner = NoSuchMethodError
    SPI = "Landroid/net/IpSecManager$SecurityParameterIndex;"
    ENC = "Landroid/net/IpSecManager$UdpEncapsulationSocket;"

    def idx_reg(i, reg):
        if -8 <= i <= 7:
            return ("insn", "const/4", reg, i)
        return ("insn", "const/16", reg, i)

    S = []
    # default verdict = FAIL (overwritten on success)
    S += [
        ("insn", "const-string", "v0", ("str", "FAIL")),
        ("insn", "iput-object", "v0", F_VERDICT),

        ("label", "try_start"),
        # ipsec = getSystemService("ipsec") as IpSecManager
        ("insn", "const-string", "v0", ("str", "ipsec")),
        ("invoke-virtual", ("p0", ACT, "getSystemService",
                            "(Ljava/lang/String;)Ljava/lang/Object;",
                            ["p0", "v0"])),
        ("insn", "move-result-object", "v1"),
        ("insn", "check-cast", "v1", ("type", IPS)),
        # lb = InetAddress.getByName("127.0.0.1")
        ("insn", "const-string", "v2", ("str", "127.0.0.1")),
        ("invoke-static", ("v2", "Ljava/net/InetAddress;", "getByName",
                           "(Ljava/lang/String;)Ljava/net/InetAddress;",
                           ["v2"])),
        ("insn", "move-result-object", "v2"),
        # encap socket
        ("invoke-virtual", ("v1", IPS, "openUdpEncapsulationSocket",
                            "()Landroid/net/IpSecManager$UdpEncapsulationSocket;",
                            ["v1"])),
        ("insn", "move-result-object", "v3"),
        # SPI
        ("invoke-virtual", ("v1", IPS, "allocateSecurityParameterIndex",
                            "(Ljava/net/InetAddress;)"
                            "Landroid/net/IpSecManager$SecurityParameterIndex;",
                            ["v1", "v2"])),
        ("insn", "move-result-object", "v4"),
        # 32-byte random key
        ("insn", "const/16", "v15", 32),
        ("insn", "new-array", "v5", "v15", ("type", "[B")),
        ("insn", "new-instance", "v6", ("type", "Ljava/security/SecureRandom;")),
        ("invoke-direct", ("v6", "Ljava/security/SecureRandom;", "<init>",
                           "()V", ["v6"])),
        ("invoke-virtual", ("v6", "Ljava/security/SecureRandom;", "nextBytes",
                            "([B)V", ["v6", "v5"])),
        # sender port
        ("insn", "new-instance", "v6", ("type", "Ljava/net/DatagramSocket;")),
        ("invoke-direct", ("v6", "Ljava/net/DatagramSocket;", "<init>",
                           "()V", ["v6"])),
        ("invoke-virtual", ("v6", "Ljava/net/DatagramSocket;", "getLocalPort",
                            "()I", ["v6"])),
        ("insn", "move-result", "v7"),
        ("invoke-virtual", ("v6", "Ljava/net/DatagramSocket;", "close",
                            "()V", ["v6"])),
        # transform: AES/CBC + UDP encap transport mode
        ("insn", "new-instance", "v8", ("type", BLD)),
        ("invoke-direct", ("v8", BLD, "<init>",
                           "(Landroid/content/Context;)V", ["v8", "p0"])),
        ("insn", "new-instance", "v9", ("type", ALG)),
        ("insn", "sget-object", "v10",
         ("field", ALG, "CRYPT_AES_CBC", "Ljava/lang/String;")),
        ("invoke-direct", ("v9", ALG, "<init>",
                           "(Ljava/lang/String;[B)V", ["v9", "v10", "v5"])),
        ("invoke-virtual", ("v8", BLD, "setEncryption",
                            "(Landroid/net/IpSecAlgorithm;)"
                            "Landroid/net/IpSecTransform$Builder;",
                            ["v8", "v9"])),
        ("insn", "move-result-object", "v8"),
        ("invoke-virtual", ("v8", BLD, "setIpv4Encapsulation",
                            "(Landroid/net/IpSecManager$UdpEncapsulationSocket;I)"
                            "Landroid/net/IpSecTransform$Builder;",
                            ["v8", "v3", "v7"])),
        ("insn", "move-result-object", "v8"),
        ("invoke-virtual", ("v8", BLD, "buildTransportModeTransform",
                            "(Ljava/net/InetAddress;"
                            "Landroid/net/IpSecManager$SecurityParameterIndex;)"
                            "Landroid/net/IpSecTransform;",
                            ["v8", "v2", "v4"])),
        ("insn", "move-result-object", "v8"),
        # 64-byte test file (all 0x5A)
        ("insn", "new-instance", "v9", ("type", "Ljava/io/File;")),
        ("invoke-virtual", ("p0", ACT, "getFilesDir", "()Ljava/io/File;",
                            ["p0"])),
        ("insn", "move-result-object", "v10"),
        ("insn", "const-string", "v11", ("str", "p1test.bin")),
        ("invoke-direct", ("v9", "Ljava/io/File;", "<init>",
                           "(Ljava/io/File;Ljava/lang/String;)V",
                           ["v9", "v10", "v11"])),
        ("insn", "const/16", "v15", 64),
        ("insn", "new-array", "v10", "v15", ("type", "[B")),
        ("insn", "const/16", "v11", 90),
        ("invoke-static", ("v10", "Ljava/util/Arrays;", "fill", "([BB)V",
                           ["v10", "v11"])),
        ("insn", "new-instance", "v11", ("type", FILE_OUTPUT_STREAM)),
        ("invoke-direct", ("v11", FILE_OUTPUT_STREAM, "<init>",
                           "(Ljava/io/File;)V", ["v11", "v9"])),
        ("invoke-virtual", ("v11", FILE_OUTPUT_STREAM, "write", "([B)V",
                            ["v11", "v10"])),
        ("invoke-virtual", ("v11", FILE_OUTPUT_STREAM, "close", "()V",
                            ["v11"])),
    ]
    # desired = 16 byte: canary `--write FILE OFFSET HEX32` kontrati
    # hex_to_bytes() tam 32 hex karakter ister (strlen==32); byte[16]
    # doluyor - 20 elemanli liste AIOOBE (length=16; index=16) veriyordu
    # (cihaz #16 logu). Boyutu listeden turet, eslesmeyi assert ile kilitle.
    desired = [0xDE, 0xAD, 0xBE, 0xEF] + list(range(0x10, 0x1C))
    assert len(desired) == 16, "HEX32 kontrati: desired tam 16 byte"
    S += [
        ("insn", "const/16", "v15", len(desired)),
        ("insn", "new-array", "v11", "v15", ("type", "[B")),
    ]
    for i, val in enumerate(desired):
        S += [
            ("insn", "const/16", "v12", val),
            idx_reg(i, "v13"),
            ("insn", "aput-byte", "v12", "v11", "v13"),
        ]

    # cmd = {bin, --encap-port, port, --sender-port, sender, --spi, spi,
    #        --aes-key, key, --write, file, 16, hex(desired)}
    S += [
        ("insn", "const/16", "v15", 13),
        ("insn", "new-array", "v14", "v15", ("type", "[Ljava/lang/String;")),
        # cmd[0] = filesDir/p1canary (prepareBinary asset'tan kopyalar)
        ("invoke-virtual", ("p0", PKG_CLS, "prepareBinary",
                            "()Ljava/lang/String;", ["p0"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(0, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),
        # cmd[1..2]
        idx_reg(1, "v19"),
        ("insn", "const-string", "v16", ("str", "--encap-port")),
        ("insn", "aput-object", "v16", "v14", "v19"),
        ("invoke-virtual", ("v3", ENC, "getPort", "()I", ["v3"])),
        ("insn", "move-result", "v16"),
        ("invoke-static", ("v16", "Ljava/lang/Integer;", "toString",
                           "(I)Ljava/lang/String;", ["v16"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(2, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),
        # cmd[3..4]
        idx_reg(3, "v19"),
        ("insn", "const-string", "v16", ("str", "--sender-port")),
        ("insn", "aput-object", "v16", "v14", "v19"),
        ("invoke-static", ("v7", "Ljava/lang/Integer;", "toString",
                           "(I)Ljava/lang/String;", ["v7"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(4, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),
        # cmd[5..6]
        idx_reg(5, "v19"),
        ("insn", "const-string", "v16", ("str", "--spi")),
        ("insn", "aput-object", "v16", "v14", "v19"),
        ("invoke-virtual", ("v4", SPI, "getSpi", "()I", ["v4"])),
        ("insn", "move-result", "v16"),
        ("invoke-static", ("v16", "Ljava/lang/Integer;",
                           "toUnsignedString", "(I)Ljava/lang/String;",
                           ["v16"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(6, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),
        # cmd[7..8]
        idx_reg(7, "v19"),
        ("insn", "const-string", "v16", ("str", "--aes-key")),
        ("insn", "aput-object", "v16", "v14", "v19"),
        ("invoke-static", ("v5", PKG_CLS, "hex", "([B)Ljava/lang/String;",
                           ["v5"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(8, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),
        # cmd[9..10]
        idx_reg(9, "v19"),
        ("insn", "const-string", "v16", ("str", "--write")),
        ("insn", "aput-object", "v16", "v14", "v19"),
        ("invoke-virtual", ("v9", "Ljava/io/File;", "getAbsolutePath",
                            "()Ljava/lang/String;", ["v9"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(10, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),
        # cmd[11..12]
        idx_reg(11, "v19"),
        ("insn", "const-string", "v16", ("str", "16")),
        ("insn", "aput-object", "v16", "v14", "v19"),
        ("invoke-static", ("v11", PKG_CLS, "hex", "([B)Ljava/lang/String;",
                           ["v11"])),
        ("insn", "move-result-object", "v16"),
        idx_reg(12, "v19"),
        ("insn", "aput-object", "v16", "v14", "v19"),

        # out = runCmd(cmd)
        ("invoke-static", ("v14", PKG_CLS, "runCmd",
                           "([Ljava/lang/String;)Ljava/lang/String;",
                           ["v14"])),
        ("insn", "move-result-object", "v20"),
        # verdict
        ("insn", "const-string", "v21", ("str", "P1 CANARY PASS")),
        ("invoke-virtual", ("v20", "Ljava/lang/String;", "contains",
                            "(Ljava/lang/CharSequence;)Z", ["v20", "v21"])),
        ("insn", "move-result", "v22"),
        ("if-eqz", "v22", ("lab", "fail")),
        ("insn", "const-string", "v21", ("str", "PASS")),
        ("insn", "iput-object", "v21", F_VERDICT),
        ("goto", ("lab", "verdict")),
        ("label", "fail"),
        ("insn", "const-string", "v21", ("str", "FAIL")),
        ("insn", "iput-object", "v21", F_VERDICT),
        ("label", "verdict"),
        ("invoke-virtual", ("p0", PKG_CLS, "show",
                            "(Ljava/lang/String;)V", ["p0", "v20"])),
        # cleanup
        ("invoke-virtual", ("v8", "Landroid/net/IpSecTransform;", "close",
                            "()V", ["v8"])),
        ("invoke-virtual", ("v4", SPI, "close", "()V", ["v4"])),
        ("invoke-virtual", ("v3", ENC, "close", "()V", ["v3"])),
        ("label", "try_end"),
        ("return-void",),

        # handler(Throwable)
        ("label", "handler"),
        ("insn", "move-exception", "v23"),
        ("insn", "new-instance", "v24", ("type", SB)),
        ("invoke-direct", ("v24", SB, "<init>", "()V", ["v24"])),
        ("insn", "const-string", "v16", ("str", "SA_HATA: ")),
        ("invoke-virtual", ("v24", SB, "append",
                            "(Ljava/lang/String;)Ljava/lang/StringBuilder;",
                            ["v24", "v16"])),
        ("invoke-virtual", ("v24", SB, "append",
                            "(Ljava/lang/Object;)Ljava/lang/StringBuilder;",
                            ["v24", "v23"])),
        ("invoke-virtual", ("v24", SB, "toString", "()Ljava/lang/String;",
                            ["v24"])),
        ("insn", "move-result-object", "v16"),
        ("insn", "iput-object", "v16", F_VERDICT),
        ("invoke-virtual", ("p0", PKG_CLS, "show",
                            "(Ljava/lang/String;)V", ["p0", "v16"])),
        ("return-void",),
    ]

    # DEX35c (invoke) / 22c (iget-iput) / 22t register operands are 4-bit
    # nibbles (max v15) and every register must be < regs(16); p0 lands on
    # v15. Compress the high scratch registers into free low slots:
    REN = {
        "v15": "v0",    # new-array size scratch (v0 free after getSystemService)
        "v16": "v12",   # cmd/handler scratch (v12 free after desired loop)
        "v19": "v13",   # cmd index (v13 free after desired loop)
        "v20": "v1",    # runCmd output (v1 free after SPI alloc)
        "v21": "v2",    # needle/verdict string (v2 free after transform build)
        "v22": "v6",    # contains() bool (v6 free after socket close)
        "v23": "v10",   # move-exception (v10 free after getFilesDir)
        "v24": "v7",    # handler SB (v7 port dead after cmd[3..4])
    }

    def _renum(it):
        if it[0] == "label":
            return it
        if it[0] == "insn":
            out = [it[0], it[1]]
            for x in it[2:]:
                if isinstance(x, str):
                    out.append(REN.get(x, x))
                elif isinstance(x, list):
                    out.append([REN.get(r, r) if isinstance(r, str) else r
                               for r in x])
                else:
                    out.append(x)
            return tuple(out)
        if it[0].startswith("invoke"):
            payload = list(it[1])
            payload[4] = [REN.get(r, r) for r in payload[4]]
            return (it[0], tuple(payload))
        if it[0].startswith("if-"):
            return (it[0], REN.get(it[1], it[1])) + tuple(it[2:])
        return it

    return [_renum(it) for it in S]


def build_dex() -> bytes:
    d = build_activity()
    return d.dumps()
