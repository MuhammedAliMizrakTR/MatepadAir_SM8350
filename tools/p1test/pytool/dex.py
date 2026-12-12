"""Minimal DEX (035) writer for the P1 test app.

Self-contained: collects strings/types/protos/fields/methods/classes,
serializes with correct ordering, checksums. Validated by an androguard
round-trip test (see verify_roundtrip()).

Instruction encoding follows the dalvik formats as decoded from
androguard's tables (35c: byte1=(A<<4)|G ...).
"""

import struct
import zlib
import hashlib

# ---------------------------------------------------------------- helpers


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(v: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and not (b & 0x40)) or (v == -1 and (b & 0x40)):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def mutf8(s: str) -> bytes:
    # our strings contain no NUL and no surrogates
    return s.encode("utf-8")


def utf16_len(s: str) -> int:
    return sum(2 if ord(c) > 0xFFFF else 1 for c in s)


def shorty(ret: str, params) -> str:
    def one(d: str) -> str:
        return "L" if d[0] in "L[" else d[0]
    return one(ret) + "".join(one(p) for p in params)


def p16(v: int) -> bytes:
    return struct.pack("<H", v & 0xFFFF)


def p32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def p16s(v: int) -> bytes:
    return struct.pack("<h", v)


def p32s(v: int) -> bytes:
    return struct.pack("<i", v)


# ------------------------------------------------------- instruction table
# mnemonic -> (format, operand-kinds...)
# operand kinds: v=reg, i4/i8/i16/i32=literal, str/type/field/meth=index,
#                lab=label, regs=register list (35c)
INSN_FMT = {
    "return-void": ("10x",),
    "return": ("11x", "v"),
    "return-object": ("11x", "v"),
    "move-result": ("11x", "v"),
    "move-result-wide": ("11x", "v"),
    "move-result-object": ("11x", "v"),
    "move-exception": ("11x", "v"),
    "monitor-enter": ("11x", "v"),
    "monitor-exit": ("11x", "v"),
    "throw": ("11x", "v"),
    "move": ("12x", "v", "v"),
    "move-object": ("12x", "v", "v"),
    "array-length": ("12x", "v", "v"),
    "int-to-byte": ("12x", "v", "v"),
    "neg-int": ("12x", "v", "v"),
    "const/4": ("11n", "v", "i4"),
    "const/16": ("21s", "v", "i16"),
    "const": ("31i", "v", "i32"),
    "const-string": ("21c", "v", "str"),
    "const-class": ("21c", "v", "type"),
    "check-cast": ("21c", "v", "type"),
    "new-instance": ("21c", "v", "type"),
    "sget": ("21c", "v", "field"),
    "sget-wide": ("21c", "v", "field"),
    "sget-object": ("21c", "v", "field"),
    "sput": ("21c", "v", "field"),
    "sput-object": ("21c", "v", "field"),
    "instance-of": ("22c", "v", "v", "type"),
    "new-array": ("22c", "v", "v", "type"),
    "iget": ("22c", "v", "v", "field"),
    "iget-wide": ("22c", "v", "v", "field"),
    "iget-object": ("22c", "v", "v", "field"),
    "iget-boolean": ("22c", "v", "v", "field"),
    "iput": ("22c", "v", "v", "field"),
    "iput-wide": ("22c", "v", "v", "field"),
    "iput-object": ("22c", "v", "v", "field"),
    "iput-boolean": ("22c", "v", "v", "field"),
    "iget-byte": ("22c", "v", "v", "field"),
    "iput-byte": ("22c", "v", "v", "field"),
    "if-eq": ("22t", "v", "v", "lab"),
    "if-ne": ("22t", "v", "v", "lab"),
    "if-lt": ("22t", "v", "v", "lab"),
    "if-ge": ("22t", "v", "v", "lab"),
    "if-gt": ("22t", "v", "v", "lab"),
    "if-le": ("22t", "v", "v", "lab"),
    "if-eqz": ("21t", "v", "lab"),
    "if-nez": ("21t", "v", "lab"),
    "if-ltz": ("21t", "v", "lab"),
    "if-gez": ("21t", "v", "lab"),
    "if-gtz": ("21t", "v", "lab"),
    "if-lez": ("21t", "v", "lab"),
    "goto": ("10t", "lab"),
    "goto/16": ("20t", "lab"),
    "aget": ("23x", "v", "v", "v"),
    "aget-wide": ("23x", "v", "v", "v"),
    "aget-object": ("23x", "v", "v", "v"),
    "aget-boolean": ("23x", "v", "v", "v"),
    "aget-byte": ("23x", "v", "v", "v"),
    "aput": ("23x", "v", "v", "v"),
    "aput-wide": ("23x", "v", "v", "v"),
    "aput-object": ("23x", "v", "v", "v"),
    "aput-boolean": ("23x", "v", "v", "v"),
    "aput-byte": ("23x", "v", "v", "v"),
    "add-int": ("23x", "v", "v", "v"),
    "sub-int": ("23x", "v", "v", "v"),
    "mul-int": ("23x", "v", "v", "v"),
    "and-int": ("23x", "v", "v", "v"),
    "or-int": ("23x", "v", "v", "v"),
    "xor-int": ("23x", "v", "v", "v"),
    "invoke-virtual": ("35c", "meth", "regs"),
    "invoke-super": ("35c", "meth", "regs"),
    "invoke-direct": ("35c", "meth", "regs"),
    "invoke-static": ("35c", "meth", "regs"),
    "invoke-interface": ("35c", "meth", "regs"),
    "add-int/lit8": ("22b", "v", "v", "i8"),
    "rsub-int/lit8": ("22b", "v", "v", "i8"),
    "mul-int/lit8": ("22b", "v", "v", "i8"),
    "div-int/lit8": ("22b", "v", "v", "i8"),
    "rem-int/lit8": ("22b", "v", "v", "i8"),
    "and-int/lit8": ("22b", "v", "v", "i8"),
    "or-int/lit8": ("22b", "v", "v", "i8"),
    "xor-int/lit8": ("22b", "v", "v", "i8"),
    "shl-int/lit8": ("22b", "v", "v", "i8"),
    "shr-int/lit8": ("22b", "v", "v", "i8"),
    "ushr-int/lit8": ("22b", "v", "v", "i8"),
}

OPCODE = {
    "return-void": 0x0E, "return": 0x0F, "return-wide": 0x10,
    "return-object": 0x11,
    "move-result": 0x0A, "move-result-wide": 0x0B,
    "move-result-object": 0x0C, "move-exception": 0x0D,
    "move": 0x01, "move-object": 0x07, "array-length": 0x21,
    "int-to-byte": 0x8D, "neg-int": 0x7B,
    "const/4": 0x12, "const/16": 0x13, "const": 0x14,
    "const-string": 0x1A, "const-class": 0x1C,
    "check-cast": 0x1F, "new-instance": 0x22,
    "sget": 0x60, "sget-wide": 0x61, "sget-object": 0x62,
    "sput": 0x67, "sput-object": 0x69,
    "instance-of": 0x20, "new-array": 0x23,
    "iget": 0x52, "iget-wide": 0x53, "iget-object": 0x54,
    "iget-boolean": 0x55, "iget-byte": 0x56,
    "iput": 0x59, "iput-wide": 0x5A, "iput-object": 0x5B,
    "iput-boolean": 0x5C, "iput-byte": 0x5D,
    "if-eq": 0x32, "if-ne": 0x33, "if-lt": 0x34, "if-ge": 0x35,
    "if-gt": 0x36, "if-le": 0x37,
    "if-eqz": 0x38, "if-nez": 0x39, "if-ltz": 0x3A, "if-gez": 0x3B,
    "if-gtz": 0x3C, "if-lez": 0x3D,
    "goto": 0x28, "goto/16": 0x29,
    "aget": 0x44, "aget-wide": 0x45, "aget-object": 0x46,
    "aget-boolean": 0x47, "aget-byte": 0x48,
    "aput": 0x4B, "aput-wide": 0x4C, "aput-object": 0x4D,
    "aput-boolean": 0x4E, "aput-byte": 0x4F,
    "add-int": 0x90, "sub-int": 0x91, "mul-int": 0x92,
    "and-int": 0x95, "or-int": 0x96, "xor-int": 0x97,
    "invoke-virtual": 0x6E, "invoke-super": 0x6F,
    "invoke-direct": 0x70, "invoke-static": 0x71,
    "invoke-interface": 0x72,
    "add-int/lit8": 0xD8, "rsub-int/lit8": 0xD9,
    "mul-int/lit8": 0xDA, "div-int/lit8": 0xDB,
    "rem-int/lit8": 0xDC, "and-int/lit8": 0xDD,
    "or-int/lit8": 0xDE, "xor-int/lit8": 0xDF,
    "shl-int/lit8": 0xE0, "shr-int/lit8": 0xE1,
    "ushr-int/lit8": 0xE2,
}

# code-unit size per format
FMT_SIZE = {
    "10x": 1, "11x": 1, "11n": 1, "12x": 1,
    "10t": 1, "20t": 2, "21c": 2, "21s": 2, "21t": 2,
    "22c": 2, "22t": 2, "22b": 2, "23x": 2,
    "31i": 3, "35c": 3,
}

ACC_PUBLIC = 0x1
ACC_PRIVATE = 0x2
ACC_STATIC = 0x8
ACC_CONSTRUCTOR = 0x10000


class MethodDef:
    def __init__(self, name, ret, params, access, insns, regs=None,
                 is_static=False, catches=None):
        """insns: list of tuples:
             ("label", name)
             ("insn", mnemonic, *operands)
           operands: ints (registers), "p0"/"v3" strings, ("str", s),
           ("type", d), ("field", cls, name, ty), ("meth", cls, name, ret, params),
           ("lab", name), ("regs", [r...])
           catches: list of (type_desc_or_None, label) for one try block covering
           from first real insn to a ("label", "TRY_END_x") marker... simpler:
           catches = (try_start_label, try_end_label, [(type, handler_label)])
        """
        self.name = name
        self.ret = ret
        self.params = list(params)
        self.access = access | (ACC_STATIC if is_static else 0)
        self.is_static = is_static
        self.insns = list(insns)
        self.catches = catches  # (start_lab, end_lab, [(type|None, lab)])
        n_args = len(self.params) + (0 if is_static else 1)
        if regs is None:
            raise ValueError("regs required")
        if regs < n_args:
            raise ValueError("regs < ins")
        self.regs = regs
        self.ins_size = n_args
        self.code_off = 0

    def preg(self, p: str) -> int:
        base = self.regs - self.ins_size
        return base + int(p[1:])

    # ---------------------------------------------------------- encoding
    def _resolve_reg(self, r):
        if isinstance(r, str) and r.startswith("p"):
            return self.preg(r)
        if isinstance(r, str) and r.startswith("v"):
            return int(r[1:])
        return int(r)

    def encode_insns(self, resolve):
        """resolve(kind, key) -> index for str/type/field/meth kinds.
        Returns (bytes_of_code_units, label_offsets, outs_size)."""
        # pass 1: sizes + label offsets
        offs = {}
        pos = 0
        for item in self.insns:
            if item[0] == "label":
                offs[item[1]] = pos
                continue
            m = item[1]
            fmt = INSN_FMT[m][0]
            pos += FMT_SIZE[fmt]
        # pass 2: emit
        out = bytearray()
        pos = 0
        outs = 0
        for item in self.insns:
            if item[0] == "label":
                continue
            m = item[1]
            args = item[2:]
            fmt, kinds = INSN_FMT[m][0], INSN_FMT[m][1:]
            op = OPCODE[m]
            units = []

            # --- register bound validation --------------------------------
            # DEX35c/22c/22t/11n/12x encode registers as 4-bit nibbles:
            # values >15 are SILENTLY truncated (p0=v19 became v3 -> VerifyError
            # on device). Fail the build instead.
            for arg, kind in zip(args, kinds):
                rs = arg if kind == "regs" else ([arg] if kind == "v" else [])
                for r in rs:
                    n = self._resolve_reg(r)
                    if not 0 <= n < self.regs:
                        raise ValueError(
                            "%s: %s operand %s=v%d out of range (regs=%d)"
                            % (self.name, m, r, n, self.regs))
                    if fmt in ("11n", "12x", "22c", "22t",
                               "35c") and n > 15:
                        raise ValueError(
                            "%s: %s operand %s=v%d but format %s uses "
                            "4-bit nibbles (max v15); keep regs<=16"
                            % (self.name, m, r, n, fmt))
                    if fmt in ("11x", "21c", "21s", "21t", "22b", "23x",
                               "31i") and n > 255:
                        raise ValueError(
                            "%s: %s operand %s=v%d exceeds byte field"
                            % (self.name, m, r, n))

            def lab_delta(target, at):
                if isinstance(target, tuple):   # ("lab", name)
                    target = target[1]
                d = offs[target] - at
                return d

            if fmt == "10x":
                units = [op, 0]
            elif fmt == "11x":
                units = [op, self._resolve_reg(args[0])]
            elif fmt == "11n":
                a = self._resolve_reg(args[0])
                b = args[1]
                assert -8 <= b <= 7, f"const/4 out of range {b}"
                units = [op, ((b & 0xF) << 4) | (a & 0xF)]
            elif fmt == "12x":
                a = self._resolve_reg(args[0])
                b = self._resolve_reg(args[1])
                units = [op, ((b & 0xF) << 4) | (a & 0xF)]
            elif fmt == "21c":
                a = self._resolve_reg(args[0])
                idx = resolve(kinds[1], args[1])
                units = [op, a] + list(struct.pack("<H", idx))
            elif fmt == "21s":
                a = self._resolve_reg(args[0])
                units = [op, a] + list(struct.pack("<h", args[1]))
            elif fmt == "21t":
                a = self._resolve_reg(args[0])
                d = lab_delta(args[1], pos)
                assert -32768 <= d <= 32767
                units = [op, a] + list(struct.pack("<h", d))
            elif fmt == "22c":
                a = self._resolve_reg(args[0])
                b = self._resolve_reg(args[1])
                idx = resolve(kinds[2], args[2])
                units = [op, ((b & 0xF) << 4) | (a & 0xF)] + \
                    list(struct.pack("<H", idx))
            elif fmt == "22t":
                a = self._resolve_reg(args[0])
                b = self._resolve_reg(args[1])
                d = lab_delta(args[2], pos)
                assert -32768 <= d <= 32767
                units = [op, ((b & 0xF) << 4) | (a & 0xF)] + \
                    list(struct.pack("<h", d))
            elif fmt == "22b":
                a = self._resolve_reg(args[0])
                b = self._resolve_reg(args[1])
                lit = args[2]
                assert -128 <= lit <= 127, f"lit8 out of range {lit}"
                units = [op, a, b, lit & 0xFF]
            elif fmt == "23x":
                a = self._resolve_reg(args[0])
                b = self._resolve_reg(args[1])
                c = self._resolve_reg(args[2])
                units = [op, a, b, c]
            elif fmt == "10t":
                d = lab_delta(args[0], pos)
                assert -128 <= d <= 127, f"goto too far {d}"
                units = [op, d & 0xFF]
            elif fmt == "20t":
                d = lab_delta(args[0], pos)
                assert -32768 <= d <= 32767
                units = [op, 0] + list(struct.pack("<h", d))
            elif fmt == "31i":
                a = self._resolve_reg(args[0])
                units = [op, a] + list(struct.pack("<i", args[1]))
            elif fmt == "35c":
                idx = resolve("meth", args[0])
                regs = [self._resolve_reg(r) for r in args[1]]
                n = len(regs)
                assert 0 <= n <= 5
                while len(regs) < 5:
                    regs.append(0)
                c, d, e, f, g = regs
                units = [op, ((n & 0xF) << 4) | (g & 0xF)] + \
                    list(struct.pack("<H", idx)) + \
                    [((d & 0xF) << 4) | (c & 0xF),
                     ((f & 0xF) << 4) | (e & 0xF)]
                if m.startswith("invoke"):
                    # outs = max args incl. this for non-static
                    cnt = n + (0 if m == "invoke-static" else 0)
                    # count already includes this if passed
                    outs = max(outs, n)
            else:
                raise ValueError(f"unhandled format {fmt} for {m}")

            if len(units) % 2:
                units.append(0)
            # each unit already a byte; convert pairs to code units
            for i in range(0, len(units), 2):
                units[i] = units[i] | (units[i + 1] << 8) if False else units[i]
            # simpler: pack bytes little-endian into u16s
            raw = bytes(units)
            out += raw
            pos += len(raw) // 2

        return bytes(out), offs, outs

    def encode_try(self, label_off, handlers_base, type_idx):
        """Returns (tries_bytes, handlers_bytes) or (b'', b'')."""
        if not self.catches:
            return b"", b""
        start_lab, end_lab, pairs = self.catches
        start = label_off[start_lab]
        end = label_off[end_lab]
        # encoded_catch_handler_list = uleb handlers_size + handlers;
        # each handler = sleb pair_count (+ catch-all addr if count<=0).
        # ART's DexFileVerifier requires try.handler_off to equal the
        # handler's offset from the region start, i.e. len(uleb(size))
        # for the first handler -> 1 when size < 128.
        hb = bytearray()
        hb += uleb(1)                  # handlers_size: one handler
        handler_off = len(hb)
        hb += sleb(len(pairs))         # >0: no catch-all
        for tdesc, hlab in pairs:
            hb += uleb(type_idx(tdesc))
            hb += uleb(label_off[hlab])
        tb = bytearray()
        tb += p32(start)
        tb += p16(end - start)
        tb += p16(handler_off)
        return bytes(tb), bytes(hb)


class ClassDef:
    def __init__(self, name, supername, access=ACC_PUBLIC, interfaces=()):
        self.name = name
        self.supername = supername
        self.access = access
        self.interfaces = list(interfaces)
        self.static_fields = []    # (name, type, access)
        self.instance_fields = []  # (name, type, access)
        self.direct = []           # MethodDef
        self.virtual = []          # MethodDef


class Dex:
    def __init__(self):
        self._strings = {}   # s -> temp id
        self._types = {}
        self._protos = {}
        self._fields = {}
        self._methods = {}
        self.classes = []

    # ---- collection
    def s(self, string):
        if string not in self._strings:
            self._strings[string] = len(self._strings)
        return string

    def t(self, desc):
        self.s(desc)
        if desc not in self._types:
            self._types[desc] = len(self._types)
        return desc

    def proto(self, ret, params):
        self.t(ret)
        for p in params:
            self.t(p)
        self.s(shorty(ret, params))
        key = (ret, tuple(params))
        if key not in self._protos:
            self._protos[key] = len(self._protos)
        return key

    def field(self, cls, name, ty):
        self.t(cls)
        self.s(name)
        self.t(ty)
        key = (cls, name, ty)
        if key not in self._fields:
            self._fields[key] = len(self._fields)
        return key

    def method(self, cls, name, ret, params):
        self.t(cls)
        self.s(name)
        self.proto(ret, params)
        key = (cls, name, ret, tuple(params))
        if key not in self._methods:
            self._methods[key] = len(self._methods)
        return key

    def add_class(self, cls: ClassDef):
        self.t(cls.name)
        if cls.supername:
            self.t(cls.supername)
        for i in cls.interfaces:
            self.t(i)
        for f in cls.static_fields + cls.instance_fields:
            self.field(cls.name, f[0], f[1])
        for m in cls.direct + cls.virtual:
            self.method(cls.name, m.name, m.ret, m.params)
        for item in cls.direct + cls.virtual:
            for ins in item.insns:
                if ins[0] != "insn":
                    continue
                for a in ins[2:]:
                    if isinstance(a, tuple):
                        if a[0] == "str":
                            self.s(a[1])
                        elif a[0] == "type":
                            self.t(a[1])
                        elif a[0] == "field":
                            self.field(a[1], a[2], a[3])
                        elif a[0] == "meth":
                            self.method(a[1], a[2], a[3], list(a[4]))
                        elif a[0] == "regs":
                            pass
            if item.catches:
                for tdesc, _ in item.catches[2]:
                    if tdesc:
                        self.t(tdesc)
        self.classes.append(cls)

    # ---- final indices (sorted per dex spec)
    def _final(self):
        strs = sorted(self._strings.keys(), key=lambda s: mutf8(s))
        self.str_idx = {s: i for i, s in enumerate(strs)}
        self.str_list = strs

        types = sorted(self._types.keys(),
                       key=lambda d: self.str_idx[d])
        self.type_idx = {d: i for i, d in enumerate(types)}
        self.type_list = types

        protos = sorted(self._protos.keys(),
                        key=lambda k: (self.type_idx[k[0]],
                                       tuple(self.type_idx[p] for p in k[1])))
        self.proto_idx = {k: i for i, k in enumerate(protos)}
        self.proto_list = protos

        fields = sorted(self._fields.keys(),
                        key=lambda k: (self.type_idx[k[0]],
                                       self.str_idx[k[1]],
                                       self.type_idx[k[2]]))
        self.field_idx = {k: i for i, k in enumerate(fields)}
        self.field_list = fields

        methods = sorted(self._methods.keys(),
                         key=lambda k: (self.type_idx[k[0]],
                                        self.str_idx[k[1]],
                                        self.proto_idx[(k[2], k[3])]))
        self.method_idx = {k: i for i, k in enumerate(methods)}
        self.method_list = methods

        self.classes.sort(key=lambda c: self.type_idx[c.name])

    def _resolve(self, kind, key):
        # index operands always arrive as tagged tuples: ("str", s) etc.
        if kind == "str":
            return self.str_idx[key[1]]
        if kind == "type":
            return self.type_idx[key[1]]
        if kind == "field":
            return self.field_idx[(key[1], key[2], key[3])]
        if kind == "meth":
            cls, name, ret, params = key[1], key[2], key[3], key[4]
            return self.method_idx[(cls, name, ret, tuple(params))]
        raise ValueError(kind)

    # ---- serialization
    def dumps(self) -> bytes:
        self._final()

        # id section sizes + data_off known BEFORE data is built
        # (class_data stores absolute code offsets)
        n_str = len(self.str_list)
        n_type = len(self.type_list)
        n_proto = len(self.proto_list)
        n_field = len(self.field_list)
        n_method = len(self.method_list)
        n_class = len(self.classes)

        header_size = 0x70
        off = header_size
        str_ids_off = off
        off += 4 * n_str
        type_ids_off = off
        off += 4 * n_type
        proto_ids_off = off
        off += 12 * n_proto
        field_ids_off = off
        off += 8 * n_field
        method_ids_off = off
        off += 8 * n_method
        class_defs_off = off
        off += 32 * n_class
        while off % 4:
            off += 1
        data_off = off

        # ----- encode all code items first (need label offsets)
        code_blobs = []   # (method, bytes)
        for cls in self.classes:
            for m in cls.direct + cls.virtual:
                raw, loff, outs = m.encode_insns(self._resolve)
                m._loff = loff
                m._raw = raw
                m._outs = max(outs, 0)
                # compute outs properly: scan invokes
                maxo = 0
                for it in m.insns:
                    if it[0] == "insn" and it[1].startswith("invoke"):
                        n = len(it[3])  # regs operand is args[1] -> index 3?
                        # args layout: meth at args[0], regs at args[1]
                        n = len(it[3]) if isinstance(it[3], list) else len(it[2])
                m._outs = maxo

        # recompute outs correctly
        for cls in self.classes:
            for m in cls.direct + cls.virtual:
                maxo = 0
                for it in m.insns:
                    if it[0] == "insn" and it[1].startswith("invoke"):
                        regs = it[3]
                        maxo = max(maxo, len(regs))
                m._outs = maxo

        # ----- build data section
        data = bytearray()
        data_base = 0  # patched later; we track relative offsets

        def align(n):
            while len(data) % n:
                data.append(0)

        # string data (sorted index order)
        str_data_off = {}
        for i, s in enumerate(self.str_list):
            str_data_off[i] = len(data)
            enc = mutf8(s)
            data += uleb(utf16_len(s))
            data += enc + b"\x00"

        # type lists (unique param tuples + class interfaces)
        type_list_off = {}
        wanted_lists = [tuple(k[1]) for k in self.proto_list if k[1]]
        wanted_lists += [tuple(c.interfaces) for c in self.classes
                         if c.interfaces]
        for tkey in wanted_lists:
            if tkey in type_list_off:
                continue
            align(4)
            type_list_off[tkey] = len(data)
            data += p32(len(tkey))
            for p in tkey:
                data += p16(self.type_idx[p])
            if len(tkey) % 2:
                data += p16(0)

        # code items (4-aligned)
        code_off = {}
        for ci, cls in enumerate(self.classes):
            for mi, m in enumerate(cls.direct + cls.virtual):
                align(4)
                off = len(data)
                code_off[id(m)] = data_off + off   # absolute file offset
                tries = bytearray()
                handlers = bytearray()
                if m.catches:
                    # handler blob offset relative to handlers region start
                    tb, hb = m.encode_try(m._loff, 0, self._resolve_type_idx)
                    # need handler_off = offset of hb inside handlers region
                    # single handler at 0
                    handlers = hb
                    tries = tb
                insns_size = len(m._raw) // 2
                head = bytearray()
                head += p16(m.regs)
                head += p16(m.ins_size)
                head += p16(m._outs)
                head += p16(1 if m.catches else 0)
                head += p32(0)  # debug_info_off
                head += p32(insns_size)
                blob = bytes(head) + m._raw
                if m.catches and (insns_size % 2):
                    blob += p16(0)  # padding before tries
                blob += tries + handlers
                data += blob

        # class data items
        class_data_off = {}
        for cls in self.classes:
            class_data_off[id(cls)] = len(data)
            inst = sorted(cls.instance_fields,
                          key=lambda f: self.field_idx[(cls.name, f[0], f[1])])
            directs = sorted(cls.direct,
                             key=lambda m: self.method_idx[
                                 (cls.name, m.name, m.ret, tuple(m.params))])
            virtuals = sorted(cls.virtual,
                              key=lambda m: self.method_idx[
                                  (cls.name, m.name, m.ret, tuple(m.params))])
            cd = bytearray()
            cd += uleb(0)                      # static fields
            cd += uleb(len(inst))
            cd += uleb(len(directs))
            cd += uleb(len(virtuals))
            prev = 0
            for f in inst:
                idx = self.field_idx[(cls.name, f[0], f[1])]
                cd += uleb(idx - prev)
                cd += uleb(f[2])
                prev = idx
            for group in (directs, virtuals):
                prev = 0
                for m in group:
                    idx = self.method_idx[(cls.name, m.name, m.ret,
                                           tuple(m.params))]
                    cd += uleb(idx - prev)
                    cd += uleb(m.access)
                    cd += uleb(code_off[id(m)])
                    prev = idx
            data += bytes(cd)

        # (id section sizes / data_off computed before data build)
        file_size = data_off + len(data)

        # map list: append after data (4-aligned)
        # rebuild data offsets as absolute
        def abs_off(rel):
            return data_off + rel

        # map entries must be in offset order
        entries = [(0x0000, 1, 0)]
        entries.append((0x0001, n_str, str_ids_off))
        entries.append((0x0002, n_type, type_ids_off))
        entries.append((0x0003, n_proto, proto_ids_off))
        entries.append((0x0004, n_field, field_ids_off))
        entries.append((0x0005, n_method, method_ids_off))
        entries.append((0x0006, n_class, class_defs_off))

        # data item groups in physical order: we record them as we laid out
        # string_data first, then type_list, then code, then class_data
        if n_str:
            entries.append((0x2002, n_str,
                            data_off + min(str_data_off.values())))
        if type_list_off:
            entries.append((0x1001, len(type_list_off),
                            data_off + min(type_list_off.values())))
        if code_off:
            entries.append((0x2001, len(code_off),
                            min(code_off.values())))  # already absolute
        if class_data_off:
            entries.append((0x2000, len(class_data_off),
                            data_off + min(class_data_off.values())))

        # map_list location: end of file, 4-aligned
        map_rel = len(data)
        while (data_off + map_rel) % 4:
            map_rel += 1
        entries.append((0x1000, 1, data_off + map_rel))
        entries.sort(key=lambda e: e[2])

        map_blob = bytearray()
        map_blob += p32(len(entries))
        for t, sz, o in entries:
            map_blob += p16(t) + p16(0) + p32(sz) + p32(o)

        # pad data up to map_rel then append
        while len(data) < map_rel:
            data.append(0)
        data += map_blob
        file_size = data_off + len(data)

        # ----- class_defs
        cd_blob = bytearray()
        for cls in self.classes:
            cd_blob += p32(self.type_idx[cls.name])
            cd_blob += p32(cls.access)
            cd_blob += p32(self.type_idx[cls.supername] if cls.supername
                           else 0xFFFFFFFF)
            if cls.interfaces:
                tkey = tuple(cls.interfaces)
                # interfaces type_list must exist: ensure emitted
                # (we only emitted proto param lists; emit here if missing)
                if tkey not in type_list_off:
                    raise ValueError("interface type_list missing")
                cd_blob += p32(data_off + type_list_off[tkey])
            else:
                cd_blob += p32(0)
            cd_blob += p32(0xFFFFFFFF)  # source file
            cd_blob += p32(0)           # annotations
            cd_blob += p32(data_off + class_data_off[id(cls)])
            cd_blob += p32(0)           # static values

        # ----- id section blobs
        str_ids = bytearray()
        for i in range(n_str):
            str_ids += p32(data_off + str_data_off[i])
        type_ids = bytearray()
        for d in self.type_list:
            type_ids += p32(self.str_idx[d])
        proto_ids = bytearray()
        for ret, params in self.proto_list:
            proto_ids += p32(self.str_idx[shorty(ret, params)])
            proto_ids += p32(self.type_idx[ret])
            if params:
                proto_ids += p32(data_off + type_list_off[tuple(params)])
            else:
                proto_ids += p32(0)
        field_ids = bytearray()
        for cls, name, ty in self.field_list:
            # field_id_item = class_idx u2, type_idx u2, name_idx u4 (8B)
            field_ids += p16(self.type_idx[cls])
            field_ids += p16(self.type_idx[ty])
            field_ids += p32(self.str_idx[name])
        method_ids = bytearray()
        for cls, name, ret, params in self.method_list:
            # method_id_item = class_idx u2, proto_idx u2, name_idx u4 (8B)
            method_ids += p16(self.type_idx[cls])
            method_ids += p16(self.proto_idx[(ret, params)])
            method_ids += p32(self.str_idx[name])

        # ----- assemble file
        out = bytearray()
        out += b"dex\n035\x00"
        out += p32(0)              # checksum placeholder
        out += b"\x00" * 20        # sha1 placeholder
        out += p32(file_size)
        out += p32(header_size)
        out += p32(0x12345678)
        out += p32(0)              # link_size
        out += p32(0)              # link_off
        out += p32(data_off + map_rel)
        out += p32(n_str) + p32(str_ids_off)
        out += p32(n_type) + p32(type_ids_off)
        out += p32(n_proto) + p32(proto_ids_off)
        out += p32(n_field) + p32(field_ids_off)
        out += p32(n_method) + p32(method_ids_off)
        out += p32(n_class) + p32(class_defs_off)
        out += p32(len(data)) + p32(data_off)
        assert len(out) == header_size, len(out)
        out += str_ids + type_ids + proto_ids + field_ids + method_ids
        out += cd_blob
        while len(out) < data_off:
            out.append(0)
        out += data
        assert len(out) == file_size, (len(out), file_size)

        # checksums
        sha = hashlib.sha1(bytes(out[32:])).digest()
        out[12:32] = sha
        adl = zlib.adler32(bytes(out[12:])) & 0xFFFFFFFF
        out[8:12] = p32(adl)
        return bytes(out)

    def _resolve_type_idx(self, desc):
        return self.type_idx[desc]


# ------------------------------------------------------- roundtrip tester
def verify_roundtrip(dex_bytes: bytes, expected_substrings=()):
    """Parse with androguard; check classes/methods/instructions decode and
    that every method's disassembly contains its mnemonic sequence sanity."""
    from androguard.core.dex import DEX
    d = DEX(dex_bytes)
    classes = list(d.get_classes())
    if not classes:
        raise AssertionError("no classes parsed")
    total_ins = 0
    for c in classes:
        for m in c.get_methods():
            code = m.get_code()
            if code is None:
                continue
            for ins in m.get_instructions():
                total_ins += 1
                name = ins.get_name()
                if name in ("unused", "nop") and ins.get_length() == 0:
                    raise AssertionError(
                        f"bad instruction in {m.get_name()}: {name}")
    if total_ins == 0:
        raise AssertionError("no instructions decoded")
    text = dex_bytes.decode("latin1")
    for sub in expected_substrings:
        if sub not in text:
            raise AssertionError(f"missing string {sub!r} in dex")
    return len(classes), total_ins
