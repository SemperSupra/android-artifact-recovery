"""U1 constant slots in bounded stack frames. No indexed or conditional paths."""
from pathlib import Path
import re
import runpy

slots = runpy.run_path(str(Path(__file__).with_name("slot_flow.py")))
UNKNOWN = slots["UNKNOWN"]
ARM = "arm64-v8a"
X86 = "x86_64"


def allocation(line, prefix):
    match = re.fullmatch(re.escape(prefix) + r"(0x[0-9a-f]{1,3})", line)
    n = int(match[1], 16) if match else 0
    return n if 16 <= n <= 512 and n % 16 == 0 else 0


def arm_frame(prefix):
    if len(prefix) in (3, 5):
        size = allocation(prefix[0], "sub sp, sp, #")
        local = size - 16
        save = f"stp x29, x30, [sp, #{local:#x}]"
        if local < 16 or prefix[1:3] != (save, f"add x29, sp, #{local:#x}"):
            return None
        if prefix[3:] not in ((), ("stur w0, [x29, #-0x4]", "ldur w0, [x29, #-0x4]")):
            return None
        return local, "x29", (save.replace("stp", "ldp"), f"add sp, sp, #{size:#x}", "ret")
    if len(prefix) == 6 and prefix[:2] == ("stp x29, x30, [sp, #-0x10]!", "mov x29, sp"):
        size = allocation(prefix[2], "sub x9, sp, #")
        if not size or prefix[3] != "and sp, x9, #0xffffffffffffffe0":
            return None
        addr = f"[sp, #{size-4:#x}]"
        if prefix[4:] != (f"str w0, {addr}", f"ldr w0, {addr}"):
            return None
        # Alignment can add padding. Admit only the guaranteed allocation
        # and never infer an FP-to-SP distance across the realignment.
        return size, None, ("mov sp, x29", "ldp x29, x30, [sp], #0x10", "ret")
    return None


def x86_frame(prefix):
    if len(prefix) not in (5, 6) or prefix[:2] != ("pushq %rbp", "movq %rsp, %rbp"):
        return None
    aligned = len(prefix) == 6
    if aligned and prefix[2] != "andq $-0x20, %rsp":
        return None
    size = allocation(prefix[-3].removesuffix(", %rsp"), "subq $")
    if not size or prefix[-3] != f"subq ${size:#x}, %rsp":
        return None
    if aligned:
        offset = re.fullmatch(r"movl %edi, (0x[0-9a-f]{1,3})\(%rsp\)", prefix[-2])
        if not offset or size % 32 or int(offset[1], 16) > size-4 or int(offset[1], 16) % 4:
            return None
        addr = f"{offset[1]}(%rsp)"
        restore = "movq %rbp, %rsp"
    else:
        addr = "-0x4(%rbp)"
        restore = f"addq ${size:#x}, %rsp"
    if prefix[-2:] != (f"movl %edi, {addr}", f"movl {addr}, %edi"):
        return None
    return size, None if aligned else "rbp", (restore, "popq %rbp", "retq")


def transfer(abi, body, size, fp):
    # Map each proven, aligned halfword to one symbolic slot in the
    # existing transfer engine. Equal SP/FP offsets must share a slot.
    indices = {}
    mapped = []
    for line in body:
        if abi == ARM:
            address = re.search(r"\[(sp|x29), #(-?0x[0-9a-f]{1,3})\]$", line)
        else:
            address = re.search(r"(-?0x[0-9a-f]{1,3})\(%(rsp|rbp)\)(?=(?:, %e?ax)?$)", line)
        if not address:
            if line not in (("sxth w0, w0", "and w0, w0, #0xffff") if abi == ARM
                            else ("cwtl", "movzwl %ax, %eax")):
                return UNKNOWN
            mapped.append(line)
            continue
        base, value = address.groups() if abi == ARM else address.groups()[::-1]
        if base not in ("sp", "rsp", fp):
            return UNKNOWN
        offset = int(value, 16) + (size if base == fp else 0)
        if offset < 0 or offset + 2 > size or offset % 2:
            return UNKNOWN
        slot = 2 * indices.setdefault(offset, len(indices))
        if slot >= 16:
            return UNKNOWN
        token = f"[sp, #{slot:#x}]" if abi == ARM else f"{slot:#x}(%rsp)"
        mapped.append(line[:address.start()] + token + line[address.end():])
    return slots["arm"](mapped) if abi == ARM else slots["x86"](mapped, 16)


def classify(abi, listing):
    if abi not in (ARM, X86) or not 1 <= len(listing) <= 64:
        return UNKNOWN
    lines = tuple(listing)
    refs = [i for i, line in enumerate(lines) if line.startswith("R_")]
    if len(refs) != 1 or refs[0] < 2:
        return UNKNOWN
    pos = refs[0]
    if lines[pos-1:pos+1] != slots["CALL"][abi]:
        return UNKNOWN
    prefix = lines[:pos-1]
    if prefix in slots["FRAMES"][abi]:
        return slots["classify"](abi, lines)
    frame = arm_frame(prefix) if abi == ARM else x86_frame(prefix)
    if not frame:
        return UNKNOWN
    size, fp, suffix = frame
    tail = lines[pos+1:]
    if abi == X86 and tail and tail[-1] in slots["PADDING"]:
        tail = tail[:-1]
    if tail[-len(suffix):] != suffix:
        return UNKNOWN
    return transfer(abi, tail[:-len(suffix)], size, fp)
