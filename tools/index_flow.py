"""Disclosed U1 frame experiment. Only model the listed straight-line instructions."""
from pathlib import Path
import re
import runpy

fixed = runpy.run_path(str(Path(__file__).with_name("frame_bounds.py")))
slots = fixed["slots"]
UNKNOWN = "UNKNOWN"
ARM, X86 = "arm64-v8a", "x86_64"

# Prologue, matching restore, usable half-open ranges, FP displacement.
# Padding from realignment and saved register areas are never addressable.
FRAMES = {
    ARM: [
        (("sub sp, sp, #0x60", "stp x29, x30, [sp, #0x50]", "add x29, sp, #0x50"),
         ("ldp x29, x30, [sp, #0x50]", "add sp, sp, #0x60", "ret"), ((0, 80),), 80),
        (("stp x29, x30, [sp, #-0x10]!", "mov x29, sp", "sub x9, sp, #0x70",
          "and sp, x9, #0xffffffffffffffe0"),
         ("mov sp, x29", "ldp x29, x30, [sp], #0x10", "ret"), ((0, 112),), None),
        (("sub sp, sp, #0x50", "stp x29, x30, [sp, #0x30]", "str x19, [sp, #0x40]",
          "add x29, sp, #0x30"),
         ("ldp x29, x30, [sp, #0x30]", "ldr x19, [sp, #0x40]", "add sp, sp, #0x50", "ret"),
         ((0, 48), (72, 80)), 48),
        (("stp x29, x30, [sp, #-0x20]!", "str x19, [sp, #0x10]", "mov x29, sp",
          "sub x9, sp, #0x40", "and sp, x9, #0xffffffffffffffe0"),
         ("mov sp, x29", "ldr x19, [sp, #0x10]", "ldp x29, x30, [sp], #0x20", "ret"),
         ((0, 64),), None),
    ],
    X86: [
        (("pushq %rbp", "movq %rsp, %rbp", "subq $0x50, %rsp"),
         ("addq $0x50, %rsp", "popq %rbp", "retq"), ((0, 80),), 80),
        (("pushq %rbp", "movq %rsp, %rbp", "andq $-0x20, %rsp", "subq $0x80, %rsp"),
         ("movq %rbp, %rsp", "popq %rbp", "retq"), ((0, 128),), None),
        (("pushq %rbx", "subq $0x40, %rsp"),
         ("addq $0x40, %rsp", "popq %rbx", "retq"), ((0, 64),), None),
        (("pushq %rbp", "movq %rsp, %rbp", "pushq %rbx", "andq $-0x20, %rsp", "subq $0x60, %rsp"),
         ("leaq -0x8(%rbp), %rsp", "popq %rbx", "popq %rbp", "retq"), ((0, 96),), None),
    ],
}


class Unsupported(Exception):
    pass


def need(condition):
    if not condition:
        raise Unsupported


class Trace:
    def __init__(self, abi, ranges, fp, saved):
        self.abi, self.ranges, self.fp, self.saved = abi, ranges, fp, saved
        self.reg = {"w0" if abi == ARM else "%edi": "input"}
        self.memory = {}
        self.mask = None
        self.called = False
        self.indexed = False
        self.written = False

    def address(self, base, disp):
        if base in ("x29", "rbp"):
            need(self.fp is not None)
            return self.fp + int(disp, 16)
        return int(disp or "0", 16)

    def transfer(self, store, reg, offset, width, index=False, extension=None):
        end = offset + width
        if self.written and not index:
            need(not store and self.memory.get((offset, end, False)) == "index")
        if index:
            need(self.called and self.mask is not None and width == 2)
            need(store != self.written)
            self.written = True
            end += 2 * self.mask
        need(offset % width == 0 and any(lo <= offset and end <= hi for lo, hi in self.ranges))
        key = (offset, end, index)
        if store:
            need(not any(a < end and b > offset for a, b, _ in self.memory))
            value = self.reg.get(reg)
            need(value in ("input", "index", "helper", "SIGN16", "ZERO16"))
            if width == 2:
                need(value in ("helper", "SIGN16", "ZERO16"))
            self.memory[key] = value
        else:
            need(key in self.memory)
            value = self.memory[key]
            if index:
                need(reg in ("w0", "%eax"))
                self.indexed = True
            self.reg[reg] = extension or value

    def call(self):
        arg, result, keep = ("w0", "w0", "w19") if self.abi == ARM else ("%edi", "%eax", "%ebx")
        need(self.mask is not None and self.reg.get(arg) == "input")
        self.reg = {keep: self.reg.get(keep)} if self.saved else {}
        self.reg[result] = "helper"
        self.called = True

    def step(self, s):
        if self.indexed:
            need(self.abi == X86 and s in ("cwtl", "movzwl %ax, %eax"))
        elif self.written:
            # From the indexed store to the paired load the only permitted
            # intermediate step is reloading the same proven index.
            need(s.startswith(("ldr w9, ", "ldrsh w0, ", "ldrh w0, ")) if self.abi == ARM
                 else s.startswith(("movl ", "movw ", "movswl ", "movzwl ")))
        if self.abi == ARM:
            self.arm(s)
        else:
            self.x86(s)

    def bound(self, dest, src, mask):
        need(not self.called and self.mask is None and self.reg.get(src) == "input")
        self.mask = int(mask, 16)
        need(0 < self.mask <= 255)
        self.reg[dest] = "index"

    def arm(self, s):
        m = re.fullmatch(r"and (w8|w19), (w0|w8), #(0x[0-9a-f]{1,2})", s)
        if m:
            need(m[1] != "w19" or self.saved)
            return self.bound(*m.groups())
        m = re.fullmatch(r"(stur|ldur|str|ldr)(h|sh)? (w0|w8|w9|w19), \[(sp|x29), #(-?0x[0-9a-f]{1,3})\]", s)
        if m:
            op, kind, reg, base, disp = m.groups()
            need(reg != "w19" or self.saved)
            need(not kind or (op, kind) in (("stur", "h"), ("ldur", "sh")))
            return self.transfer(op.startswith("st"), reg, self.address(base, disp), 2 if kind else 4,
                                 extension="SIGN16" if kind == "sh" else None)
        m = re.fullmatch(r"mov w(9|10), w8", s)
        if m:
            need(self.reg.get("w8") == "index")
            self.reg["w" + m[1]] = "index"
            return
        m = re.fullmatch(r"add x8, sp, #(0x[0-9a-f]{1,3})", s)
        if m:
            self.reg["w8"] = int(m[1], 16)
            return
        if s in ("lsl x8, x19, #1", "ubfiz x8, x19, #1, #32"):
            need(self.reg.get("w19") == "index")
            self.reg["w8"] = "scaled"
            return
        if s == "mov x9, sp":
            self.reg["w9"] = 0
            return
        m = re.fullmatch(r"(strh|ldrsh|ldrh) (w0|w9), \[x([89]), x(8|9|10)(, lsl #1)?\]", s)
        need(m)
        op, reg, base, idx, shift = m.groups()
        offset = self.reg.get("w" + base)
        need(type(offset) is int and self.reg.get("w" + idx) == ("index" if shift else "scaled"))
        self.transfer(op == "strh", reg, offset, 2, True, "SIGN16" if op == "ldrsh" else "ZERO16")

    def x86(self, s):
        if s in ("movl %edi, %eax", "movl %edi, %ebx"):
            need(not self.called and (s.endswith("eax") or self.saved))
            self.reg[s[-4:]] = self.reg["%edi"]
            return
        m = re.fullmatch(r"andl \$(0x[0-9a-f]{1,2}), (%e[ab]x)", s)
        if m:
            return self.bound(m[2], m[2], m[1])
        if s == "movw %ax, %cx":
            need(self.reg.get("%eax") in ("helper", "SIGN16"))
            self.reg["%ecx"] = "helper"
            return
        if s in ("cwtl", "movzwl %ax, %eax"):
            need(self.reg.get("%eax") == "partial")
            self.reg["%eax"] = "SIGN16" if s == "cwtl" else "ZERO16"
            return
        m = re.fullmatch(r"(movl|movw|movswl|movzwl) (.+), (.+)", s)
        need(m)
        op, src, dest = m.groups()
        store = src.startswith("%")
        reg, addr = (src, dest) if store else (dest, src)
        a = re.fullmatch(r"(-?0x[0-9a-f]{1,3})?\(%(rbp|rsp)(?:,%r([ab])x,2)?\)", addr)
        need(a)
        disp, base, idx = a.groups()
        if idx:
            need(self.reg.get("%e" + idx + "x") == "index")
        extension = None
        if op == "movl":
            need(reg in ("%edi", "%eax", "%ebx") and (reg != "%ebx" or self.saved))
        elif op == "movw":
            need(reg in ("%ax", "%cx") if store else reg == "%ax")
            reg = "%e" + reg[1:]
            extension = "partial"
        else:
            need(not store and reg == "%eax")
            extension = "SIGN16" if op == "movswl" else "ZERO16"
        self.transfer(store, reg, self.address(base, disp), 4 if op == "movl" else 2, bool(idx), extension)


def classify(abi, listing):
    result = fixed["classify"](abi, listing)
    if result != UNKNOWN or abi not in FRAMES or len(listing) > 64:
        return result
    lines = tuple(listing)
    if abi == X86 and lines and lines[-1] in slots["PADDING"]:
        lines = lines[:-1]
    for prefix, suffix, ranges, fp in FRAMES[abi]:
        if lines[:len(prefix)] != prefix or lines[-len(suffix):] != suffix:
            continue
        body = lines[len(prefix):-len(suffix)]
        sites = [i for i in range(len(body)) if body[i:i+2] == slots["CALL"][abi]]
        if len(sites) != 1:
            return UNKNOWN
        i = sites[0]
        saved = any(s.startswith(("pushq %rbx", "str x19,")) for s in prefix)
        trace = Trace(abi, ranges, fp, saved)
        try:
            for s in body[:i]:
                trace.step(s)
            trace.call()
            for s in body[i+2:]:
                trace.step(s)
        except Unsupported:
            return UNKNOWN
        result = trace.reg.get("w0" if abi == ARM else "%eax")
        if trace.indexed and result in ("SIGN16", "ZERO16"):
            return result
    return UNKNOWN
