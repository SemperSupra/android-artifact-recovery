"""Fixture-scoped substitutions. Call only after all raw input pins have matched."""
from pathlib import Path
import runpy

repair = runpy.run_path(str(Path(__file__).with_name("repair_jadx_kotlin_java.py")))["repair"]
GETTERS = {"original": "getFnv1a64-s-VKNKU", "ddc": "getFnv1a64_s_VKNKU",
           "jadx": "m1497getFnv1a64sVKNKU", "ordered": "getFnv1a64_s_VKNKU",
           "changed": "getFnv1a64_s_VKNKU"}


def once(text, old, new):
    if text.count(old) != 1:
        raise ValueError(f"unmatched source anchor {old[:55]}")
    return text.replace(old, new)


def native(files, provider):
    bridge, data = "NativePayloadStats.java", "PayloadStats.java"
    ctor, code, render, field = {
        "ddc": ("constructor_impl", "hashCode_impl", "toString_impl", "nativeAnalyze"),
        "jadx": ("m178constructorimpl", "m190hashCodeimpl", "m224toStringimpl", "jArrNativeAnalyze"),
    }[provider]
    candidate = once(files[bridge], f"kotlin.ULong.{ctor}({field}[0])", field + "[0]")
    text = once(files[data], "kotlin.ULong." + code + "(", "java.lang.Long.hashCode(")
    text = once(text, "kotlin.ULong." + render + "(", "java.lang.Long.toUnsignedString(")
    changes = ["unsigned-construction", "unsigned-hash", "unsigned-rendering"]
    if provider == "jadx":
        names = ["Fnv1a64", "Length", "ZeroCount", "AsciiCount", "LongestRun", "DistinctBytes"]
        for i, name in enumerate(names, 1):
            suffix = "-s-VKNKU, reason: not valid java name and" if i == 1 else ", reason:"
            kind = "long" if i == 1 else "int"
            start = (f"/* JADX INFO: renamed from: component{i}{suffix} from getter */\n"
                     f"    public final {kind} ")
            text = once(text, start + "get" + name + "()", start + f"component{i}()")
            changes.append(f"component{i}")
    return {bridge: candidate, data: text}, changes


def object_variants(files):
    """Change one method on the fixed assisted DDC release only."""
    data = "PayloadStats.java"
    fields = ("length", "zeroCount", "asciiCount", "longestRun", "distinctBytes")
    old = "        int " + "\n        ".join(f"hashCode = Integer.hashCode(this.{x});" for x in fields)
    old += "\n        return ((((hashCode_impl * 31 + hashCode) * 31 + hashCode) * 31 + hashCode) * 31 + hashCode) * 31 + hashCode;"
    steps = "".join(f"        hashCode_impl = 31 * hashCode_impl + Integer.hashCode(this.{x});\n" for x in fields)
    for name, result in (("ordered", "hashCode_impl"), ("changed", "hashCode_impl + 1")):
        yield name, {**files, data: once(files[data], old, steps + f"        return {result};")}


def managed(files, provider):
    name = "GoldenRecordFingerprint.java"
    text = files[name]
    if provider == "jadx":
        updated, rules = repair(text)
        return {name: updated}, [r.rule_id for r in rules]
    if provider != "ddc":
        raise ValueError("provider")
    pairs = [
        ('startsWith$default(it, "#", false, 2, null)', 'startsWith(it, "#", false)'),
        ("indexOf$default((CharSequence) (Object) line, '=', 0, false, 6, null)",
         "indexOf((CharSequence) (Object) line, '=', 0, false)"),
        ('kotlin.text.StringsKt.substringBefore$default((String) iterator.next(), \'=\', (String) null, 2, null)',
         'beforeEquals((String) iterator.next())'),
        ('    public final org.sempersupra.aar.golden.kotlin.GoldenRecordFingerprint.Result fingerprint(java.lang.String input) {',
         "    private static String beforeEquals(String s) { return kotlin.text.StringsKt.substringBefore(s, '=', s); }\n"
         "    public final org.sempersupra.aar.golden.kotlin.GoldenRecordFingerprint.Result fingerprint(java.lang.String input)"
         " throws java.security.NoSuchAlgorithmException {"),
    ]
    for old, new in pairs:
        text = once(text, old, new)
    for mask, sep, postfix in [(62, " ", ""), (26, "\\n", "\\n"), (30, "", "")]:
        tail = f", {mask}, null)"
        lines = [line for line in text.splitlines() if tail in line and "Kt.joinToString$default(" in line]
        line, = lines
        after = '(CharSequence) "\\n"' if mask == 26 else "(CharSequence) null"
        args = f'(CharSequence) "{sep}", (CharSequence) null, {after}, 0, (CharSequence) null, '
        fixed = once(line, args, f'"{sep}", "", "{postfix}", -1, "...", ')
        fixed = once(fixed, "Kt.joinToString$default(", "Kt.joinToString(")
        text = once(text, line, once(fixed, tail, ")"))
    return {name: text}, ["startsWith", "indexOf", "substringBefore", "checked-exception",
                           "join-62", "join-26", "join-30"]
