"""Experimental straight-line IR for the public U1 caller oracle.

Input is one normalized llvm-objdump listing, including its relocation.
No source, symbol labels, build flags or observations enter the analysis.
"""
from dataclasses import dataclass
import re

ARM, X86 = "arm64-v8a", "x86_64"
CALL = {ARM: ("bl target", "R_AARCH64_CALL26 record_offset"),
        X86: ("callq target", "R_X86_64_PLT32 record_offset-0x4")}


class Stop(Exception):
    pass


def check(ok, reason):
    if not ok:
        raise Stop(reason)


@dataclass(frozen=True)
class Address:
    base: str
    disp: int = 0
    index: str = ""
    scale: int = 1


@dataclass(frozen=True)
class Op:
    kind: str
    dst: str = ""
    src: str = ""
    arg: object = None
    width: int = 0
    extend: str = ""


def integer(text):
    return int(text, 0)


def arm(s):
    m = re.fullmatch(r"(ldur|ldr|str|stur)(sh|h)? (w\d+), \[(sp|x\d+)(?:, #(-?0x[\da-f]+)|, (x\d+)(, lsl #1)?)?\]", s)
    if m:
        name, size, reg, base, disp, idx, twice = m.groups()
        addr = Address(base, integer(disp or "0"), idx or "", 2 if twice else 1)
        if name.startswith("st"):
            check(size != "sh", "store-width")
            return Op("store", src=reg, arg=addr, width=2 if size else 4)
        return Op("load", reg, arg=addr, width=2 if size else 4,
                  extend={"sh": "SIGN16", "h": "ZERO16", None: ""}[size])
    m = re.fullmatch(r"(?:mov (x\d+), sp|add (x\d+), sp, #(0x[\da-f]+))", s)
    if m:
        return Op("base", m[1] or m[2], arg=integer(m[3] or "0"))
    m = re.fullmatch(r"mov (w\d+), (w\d+|#0x[\da-f]+)", s)
    if m:
        return Op("const", m[1], arg=integer(m[2][1:])) if m[2][0] == "#" else Op("copy", m[1], m[2])
    m = re.fullmatch(r"(and|lsr|add|orr) (w\d+), (w\d+), #(0x[\da-f]+|\d+)", s)
    if m:
        return Op(m[1], m[2], m[3], integer(m[4]))
    m = re.fullmatch(r"(eor|mul) (w\d+), (w\d+), (w\d+)(?:, lsr #(\d+))?", s)
    if m:
        check(not m[5] or m[1] == "eor", "shift")
        return Op(m[1], m[2], m[3], m[4], int(m[5] or 0))
    m = re.fullmatch(r"(?:lsl (x\d+), (x\d+), #1|ubfiz (x\d+), (x\d+), #1, #32)", s)
    if m:
        return Op("twice", m[1] or m[3], m[2] or m[4])
    if s == "sxth w0, w0":
        return Op("extend", "w0", "w0", extend="SIGN16")
    return Op("unsupported")


def x86(s):
    if s == "cwtl":
        return Op("extend", "%eax", "%eax", extend="SIGN16")
    m = re.fullmatch(r"(movl|movw|movswl|movzwl) (.+), (.+)", s)
    if m:
        name, src, dst = m.groups()
        ext = {"movswl": "SIGN16", "movzwl": "ZERO16"}.get(name, "")
        if src.startswith("%") and dst.startswith("%"):
            if ext and src == "%ax" and dst == "%eax":
                return Op("extend", dst, src, extend=ext)
            if name == "movl" and re.fullmatch(r"%e(?:[abcd]x|di), %e(?:[abcd]x|di)", src + ", " + dst):
                return Op("copy", dst, src)
            if name == "movw" and (src, dst) == ("%ax", "%cx"):
                return Op("low", dst, src)
            return Op("unsupported")
        store = src.startswith("%")
        address, reg = (dst, src) if store else (src, dst)
        a = re.fullmatch(r"(-?0x[\da-f]+)?\(%(rsp|rbp)(?:,(%r[abcd]x)(?:,([1248]))?)?\)", address)
        check(a and not (store and ext), "address")
        check(re.fullmatch(r"%[ac]x" if name == "movw" else r"%e(ax|bx|cx|di)", reg), "register")
        addr = Address(a[2], integer(a[1] or "0"), a[3] or "", int(a[4] or 1))
        width = 4 if name == "movl" else 2
        if store:
            return Op("store", src=reg, arg=addr, width=width)
        return Op("load", reg, arg=addr, width=width, extend=ext)
    m = re.fullmatch(r"(andl|shrl|addl) \$(0x[\da-f]+), (%e[abc]x)", s)
    if m:
        return Op({"andl": "and", "shrl": "lsr", "addl": "add"}[m[1]], m[3], m[3], integer(m[2]))
    m = re.fullmatch(r"shll (%e[abc]x)", s)
    if m:
        return Op("twice", m[1], m[1])
    m = re.fullmatch(r"xorl (%e(?:[abc]x|di)), (%e[abc]x)", s)
    if m:
        return Op("eor", m[2], m[2], m[1])
    return Op("unsupported")


def decode(abi, listing):
    check(abi in CALL and 1 <= len(listing) <= 80, "input")
    lines = [s.split(" //", 1)[0] for s in listing]
    refs = [i for i, s in enumerate(lines) if s.startswith("R_")]
    check(len(refs) == 1 and refs[0] > 0, "reference")
    i = refs[0]
    check(tuple(lines[i-1:i+1]) == CALL[abi], "call-site")
    if abi == X86:
        while lines and re.fullmatch(r"nop(?:[lw] (?:%cs:)?\(%rax(?:,%rax)?\))?", lines[-1]):
            lines.pop()
    return lines[:i-1], lines[i+1:]


@dataclass(frozen=True)
class Frame:
    size: int
    fp: object
    reserved: tuple
    preserved: tuple


def frame(abi, prefix, tail):
    """Derive allocation and pair each save with a reverse restore."""
    pre, post = list(prefix), list(tail)
    def take(pattern):
        m = re.fullmatch(pattern, pre[0]) if pre else None
        if m:
            pre.pop(0)
        return m

    def pop(expected):
        check(post and post.pop() == expected, "restore")

    saved, reserved = [], []
    fp = None
    if abi == X86:
        pop("retq")
        base = take("pushq %rbp")
        if base:
            check(take("movq %rsp, %rbp"), "frame-pointer")
            pop("popq %rbp")
        if take("pushq %rbx"):
            saved.append("%ebx")
            pop("popq %rbx")
        aligned = take(r"andq \$-0x20, %rsp")
        m = take(r"subq \$(0x[\da-f]+), %rsp")
        if not m:
            check(not aligned and take("pushq %rax"), "allocation")
            pop("popq %rcx")
            size = 8
        else:
            size = integer(m[1])
        if aligned:
            check(base and size % 32 == 0, "alignment")
            pop("leaq -0x8(%rbp), %rsp" if saved else "movq %rbp, %rsp")
        else:
            if m:
                pop("addq $" + m[1] + ", %rsp")
            fp = size + 8 * len(saved) if base else None
            check((size + 8 * (bool(base) + len(saved))) % 16 == 8, "alignment")
    else:
        pop("ret")
        m = take(r"sub sp, sp, #(0x[\da-f]+)")
        if m:
            size = integer(m[1])
            pop(f"add sp, sp, #{m[1]}")
            save = take(r"stp x29, x30, \[sp, #(0x[\da-f]+)\]")
            check(save, "save")
            fp = integer(save[1])
            reserved.append((fp, fp + 16))
            extra = take(r"str x19, \[sp, #(0x[\da-f]+)\]")
            if extra:
                start = integer(extra[1])
                reserved.append((start, start + 8))
                saved.append("w19")
                pop(f"ldr x19, [sp, #{extra[1]}]")
            pop(f"ldp x29, x30, [sp, #{save[1]}]")
            check(take(fr"add x29, sp, #{save[1]}"), "frame-pointer")
        else:
            save = take(r"stp x29, x30, \[sp, #-(0x10|0x20)\]!")
            check(save, "allocation")
            pop(f"ldp x29, x30, [sp], #{save[1]}")
            if save[1] == "0x20":
                check(take(r"str x19, \[sp, #0x10\]"), "save")
                saved.append("w19")
                pop("ldr x19, [sp, #0x10]")
            check(take("mov x29, sp"), "frame-pointer")
            m = take(r"sub x9, sp, #(0x[\da-f]+)")
            check(m and take("and sp, x9, #0xffffffffffffffe0"), "realignment")
            size = integer(m[1])
            pop("mov sp, x29")
        check(size % 16 == 0, "alignment")
    check(0 < size <= 1024, "extent")
    for i, (start, end) in enumerate(reserved):
        check(start % 8 == 0 and end <= size and
              all(end <= lo or start >= hi for lo, hi in reserved[:i]), "saved-area")
    return Frame(size, fp, tuple(reserved), tuple(saved)), pre, post


@dataclass(frozen=True)
class Value:
    origin: tuple
    domain: object = None
    extension: str = ""


INPUT = Value(("input",))
HELPER = Value(("helper",))


def derive(op, a, b=None):
    """Keep provenance distinct even when two expressions have the same range."""
    x = op.arg
    if op.kind == "extend":
        check(a.origin == HELPER.origin, "other-source")
        return Value(a.origin, extension=op.extend)
    if op.kind == "low":
        check(a.origin == HELPER.origin, "other-source")
        return HELPER
    if op.kind == "copy":
        check(a.origin[0] != "base", "truncated-pointer")
        return a
    check(a.origin[0] != "base" and (not b or b.origin[0] != "base"), "pointer-arithmetic")
    if a.origin == HELPER.origin:
        check(op.kind == "and" and x == 65535, "modified-result")
        return Value(a.origin, extension="ZERO16")
    check(not b or b.origin != HELPER.origin, "modified-result")
    domain = None
    if op.kind == "and":
        check(0 <= x <= 255, "mask")
        domain = frozenset(i & x for i in range(256))
    elif op.kind == "lsr":
        check(0 <= x < 32, "shift")
    elif op.kind == "eor":
        check(op.width < 32, "shift")
    elif a.domain is not None:
        if op.kind == "mul":
            check(b.domain is not None and len(b.domain) * len(a.domain) <= 256, "product")
            domain = frozenset(i*j for i in a.domain for j in b.domain)
        elif op.kind == "twice":
            domain = frozenset(2*i for i in a.domain)
        elif op.kind == "add":
            domain = frozenset(i+x for i in a.domain)
        elif op.kind == "orr":
            domain = frozenset(i | x for i in a.domain)
    check(domain is None or max(domain) < 2**32, "wrap")
    return Value((op.kind, a.origin, b.origin if b else x, op.width), domain)


def reg(name):
    if name.startswith("x"):
        return "w" + name[1:]
    return {"%rax": "%eax", "%rbx": "%ebx", "%ax": "%eax", "%cx": "%ecx"}.get(name, name)


def trace(abi, layout, ops):
    registers = {"w0" if abi == ARM else "%edi": INPUT}
    memory = {}

    def get(name):
        check(reg(name) in registers, "unknown-register")
        return registers[reg(name)]

    def address(addr, width):
        start = addr.disp
        if addr.base in ("rbp", "x29"):
            check(layout.fp is not None, "unstable-base")
            start += layout.fp
        elif addr.base not in ("rsp", "sp"):
            pointer = get(addr.base)
            check(pointer.origin[0] == "base", "unknown-base")
            start += pointer.origin[1]
        idx = get(addr.index) if addr.index else None
        check(not idx or (idx.domain is not None and idx.origin[0] != "base"), "unbounded-index")
        offsets = [start + addr.scale*i for i in idx.domain] if idx else [start]
        lo, hi = min(offsets), max(offsets) + width
        check(lo >= 0 and hi <= layout.size and all(i % width == 0 for i in offsets), "range")
        check(all(hi <= a or b <= lo for a, b in layout.reserved), "saved-area")
        return lo, hi, start, idx, addr.scale, width

    for op in ops:
        if op.kind == "call":
            registers = {k: v for k, v in registers.items() if k in layout.preserved}
            registers["w0" if abi == ARM else "%eax"] = HELPER
            continue
        check(op.kind != "unsupported", "unsupported-operation")
        dest = reg(op.dst)
        if abi == ARM and dest:
            check(re.fullmatch(r"w(?:[0-9]|1[0-7]|19)", dest), "reserved-register")
        if dest in ("w19", "%ebx"):
            check(dest in layout.preserved, "unsaved-register")
        if op.kind == "base":
            value = Value(("base", op.arg))
        elif op.kind == "const":
            check(op.arg < 2**32, "constant")
            value = Value(("const", op.arg), frozenset([op.arg]))
        elif op.kind in ("load", "store"):
            key = address(op.arg, op.width)
            if op.kind == "store":
                check(all(key[1] <= old[0] or old[1] <= key[0] for old in memory), "possible-overwrite")
                value = get(op.src)
                check(value.origin[0] != "base", "pointer-spill")
                if op.width == 2:
                    check(value.origin == HELPER.origin, "other-source")
                    value = HELPER
                memory[key] = value
                continue
            check(key in memory, "unmatched-load")
            value = memory[key]
            if op.extend:
                check(value.origin == HELPER.origin, "other-source")
                value = Value(value.origin, extension=op.extend)
        else:
            value = derive(op, get(op.src), get(op.arg) if op.kind in ("mul", "eor") else None)
        registers[dest] = value
    return get("w0" if abi == ARM else "%eax")


def analyze(abi, listing):
    stage = "decode"
    try:
        prefix, tail = decode(abi, listing)
        stage = "frame"
        layout, before, after = frame(abi, prefix, tail)
        stage = "lift"
        lift = arm if abi == ARM else x86
        ops = [*map(lift, before), Op("call"), *map(lift, after)]
        check(all(op.kind != "unsupported" for op in ops), "unsupported-instruction")
        stage = "provenance"
        result = trace(abi, layout, ops)
        stage = "interpret"
        check(result.origin == HELPER.origin and result.extension in ("SIGN16", "ZERO16"), "no-extension")
        return dict(label=result.extension, stage="accepted", reason="proven")
    except Stop as stop:
        return dict(label="UNKNOWN", stage=stage, reason=str(stop))
