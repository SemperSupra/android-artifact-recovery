"""Frozen U1 O0 functions and a single-record standard stream adapter."""
import json
import re
import sys


def after_call(abi, lines):
    refs = [i for i, line in enumerate(lines) if line.startswith("R_")]
    if len(refs) != 1 or refs[0] == 0:
        return []
    i = refs[0]
    target = {"arm64-v8a": ("bl ", "R_AARCH64_CALL26 record_offset"),
              "x86_64": ("callq ", "R_X86_64_PLT32 record_offset-0x4")}
    if abi not in target:
        return []
    opcode, relocation = target[abi]
    if not lines[i-1].startswith(opcode) or lines[i] != relocation:
        return []
    return lines[i+1:]


def classify(abi, lines):
    tail = after_call(abi, lines)
    if not tail:
        return "UNKNOWN"
    if abi == "x86_64":
        end = ["addq $0x10, %rsp", "popq %rbp", "retq"]
        mask = "movzwl %ax, %eax"
        store = r"movw %ax, (-0x[2468ace]\(%rbp\))"
        reload = "movswl {}, %eax"
        if tail[-1] in ("nopw %cs:(%rax,%rax)", "nopl (%rax)", "nopl (%rax,%rax)"):
            tail = tail[:-1]
    else:
        end = ["ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"]
        mask = "and w0, w0, #0xffff"
        store = r"sturh w0, (\[x29, #-0x[2468ace]\])"
        reload = "ldursh w0, {}"
    if tail == [mask, *end]:
        return "ZERO16"
    if len(tail) == len(end) + 2 and tail[2:] == end:
        saved = re.fullmatch(store, tail[0])
        if saved and tail[1] == reload.format(saved[1]):
            return "SIGN16"
    return "UNKNOWN"


if __name__ == "__main__":
    abi, block = json.load(sys.stdin)
    print(classify(abi, block))
