"""Experimental halfword provenance for disclosed U1 straight-line frames."""
import re

UNKNOWN = "UNKNOWN"
ARM_FRAME = ("sub sp, sp, #0x20", "stp x29, x30, [sp, #0x10]", "add x29, sp, #0x10")
X86_FRAME = ("pushq %rbp", "movq %rsp, %rbp", "subq $0x10, %rsp",
             "movl %edi, -0x4(%rbp)", "movl -0x4(%rbp), %edi")
# Each supported prefix determines the valid suffix and local extent below
# the saved registers. All offsets are converted to post-prologue SP.
FRAMES = {
    "arm64-v8a": {
        ARM_FRAME: (("ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"), 16),
        ARM_FRAME + ("stur w0, [x29, #-0x4]", "ldur w0, [x29, #-0x4]"):
            (("ldp x29, x30, [sp, #0x10]", "add sp, sp, #0x20", "ret"), 16),
        ("stp x29, x30, [sp, #-0x10]!", "mov x29, sp"):
            (("ldp x29, x30, [sp], #0x10", "ret"), 0),
    },
    "x86_64": {
        X86_FRAME: (("addq $0x10, %rsp", "popq %rbp", "retq"), 16),
        ("pushq %rax",): (("popq %rcx", "retq"), 8),
    },
}
CALL = {"arm64-v8a": ("bl target", "R_AARCH64_CALL26 record_offset"),
        "x86_64": ("callq target", "R_X86_64_PLT32 record_offset-0x4")}
PADDING = {"nopw %cs:(%rax,%rax)", "nopw (%rax,%rax)", "nopl (%rax)", "nopl (%rax,%rax)"}


def arm(lines):
    live = {"w0"}
    slots = set()
    result = UNKNOWN
    for line in lines:
        if line in ("sxth w0, w0", "and w0, w0, #0xffff"):
            result = "SIGN16" if line.startswith("sxth") else "ZERO16"
            continue
        op = re.fullmatch(r"(sturh|strh|ldursh|ldurh|ldrsh|ldrh) (w[08]), \[(sp|x29), #(-?0x[0-9a-f])\]", line)
        if not op:
            return UNKNOWN
        name, reg, base, disp = op.groups()
        offset = int(disp, 16) + (16 if base == "x29" else 0)
        if not 0 <= offset < 16 or offset % 2:
            return UNKNOWN
        if name.startswith("st"):
            if reg not in live or offset in slots:
                return UNKNOWN
            slots.add(offset)
        elif offset in slots:
            live.add(reg)
            if reg == "w0":
                result = "SIGN16" if name.endswith("sh") else "ZERO16"
        else:
            return UNKNOWN
    return result


def x86(lines, size):
    slots = set()
    result = UNKNOWN
    for line in lines:
        if line in ("cwtl", "movzwl %ax, %eax"):
            result = "SIGN16" if line == "cwtl" else "ZERO16"
            continue
        transfer = re.fullmatch(r"(movw|movswl|movzwl) (.+), (.+)", line)
        if not transfer:
            return UNKNOWN
        op, source, dest = transfer.groups()
        store = source == "%ax" and op == "movw"
        address = re.fullmatch(r"(-?0x[0-9a-f]+)\(%(rbp|rsp)\)", dest if store else source)
        if not address or (address[2] == "rbp" and size != 16):
            return UNKNOWN
        offset = int(address[1], 16) + (size if address[2] == "rbp" else 0)
        if not 0 <= offset < size or offset % 2:
            return UNKNOWN
        if store:
            if offset in slots:
                return UNKNOWN
            slots.add(offset)
        elif offset not in slots or dest != ("%ax" if op == "movw" else "%eax"):
            return UNKNOWN
        elif op == "movw":
            result = UNKNOWN
        else:
            result = "SIGN16" if op == "movswl" else "ZERO16"
    return result


def classify(abi, listing):
    """Only proven transfers are admitted. Unsupported writes end the proof."""
    if abi not in FRAMES or not 1 <= len(listing) <= 64:
        return UNKNOWN
    lines = tuple(listing)
    refs = [i for i, line in enumerate(lines) if line.startswith("R_")]
    if len(refs) != 1 or refs[0] < 2:
        return UNKNOWN
    pos = refs[0]
    frame = FRAMES[abi].get(lines[:pos-1])
    if not frame or lines[pos-1:pos+1] != CALL[abi]:
        return UNKNOWN
    suffix, size = frame
    tail = lines[pos+1:]
    if abi == "x86_64" and tail and tail[-1] in PADDING:
        tail = tail[:-1]
    if tail[-len(suffix):] != suffix:
        return UNKNOWN
    body = tail[:-len(suffix)]
    if abi == "arm64-v8a":
        if not size and any(line not in ("sxth w0, w0", "and w0, w0, #0xffff") for line in body):
            return UNKNOWN
        return arm(body)
    return x86(body, size)
