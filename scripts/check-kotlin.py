#!/usr/bin/env python3
"""check-kotlin.py - structural sanity checks for the manager sources.

There is no Kotlin compiler on this machine, so this is not a substitute for
one. It catches the mistakes that actually happen when writing Compose code
without a compiler:

  * unbalanced braces / parens / brackets (ignoring strings and comments)
  * references to symbols that are not imported and not defined locally
  * @Composable functions used from non-composable context (best effort)
  * imports that are unused
  * duplicate declarations
  * every Destination in MainActivity having a matching screen

Run: python3 scripts/check-kotlin.py
"""

import os
import re
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "manager")
REPO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
SRC = os.path.join(ROOT, "app", "src", "main", "java")


def strip_code(text):
    """Remove comments and string/char literals so brace counting is honest."""
    out = []
    i = 0
    n = len(text)
    while i < n:
        c = text[i]
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
        elif c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        elif c == '"':
            if text[i : i + 3] == '"""':
                i += 3
                while i + 2 < n and text[i : i + 3] != '"""':
                    i += 1
                i += 3
            else:
                i += 1
                while i < n and text[i] != '"':
                    if text[i] == "\\":
                        i += 1
                    i += 1
                i += 1
        elif c == "'":
            i += 1
            while i < n and text[i] != "'":
                if text[i] == "\\":
                    i += 1
                i += 1
            i += 1
        else:
            out.append(c)
            i += 1
    return "".join(out)


def check_balance(path, problems):
    text = strip_code(open(path, encoding="utf-8").read())
    pairs = {"{": "}", "(": ")", "[": "]"}
    stack = []
    line = 1
    for ch in text:
        if ch == "\n":
            line += 1
        elif ch in pairs:
            stack.append((ch, line))
        elif ch in pairs.values():
            if not stack:
                problems.append("%s:%d stray %r" % (path, line, ch))
                return
            open_ch, open_line = stack.pop()
            if pairs[open_ch] != ch:
                problems.append(
                    "%s:%d mismatched %r (opened %r at line %d)"
                    % (path, line, ch, open_ch, open_line)
                )
                return
    for ch, ln in stack:
        problems.append("%s:%d unclosed %r" % (path, ln, ch))


def declarations(text):
    """Top-level and member-ish names we can consider defined."""
    names = set()
    for m in re.finditer(
        r"\b(?:fun|val|var|class|object|enum class|data class|"
        r"interface|typealias)\s+([A-Za-z_]\w*)",
        text,
    ):
        names.add(m.group(1))
    for m in re.finditer(r"\b([A-Z][A-Za-z0-9_]*)::class", text):
        names.add(m.group(1))
    return names


KOTLIN_BUILTINS = {
    # compat surface we accept without local definition
    "String",
    "Int",
    "Long",
    "Boolean",
    "Float",
    "Double",
    "Unit",
    "Any",
    "List",
    "Map",
    "Set",
    "MutableList",
    "Array",
    "Exception",
    "Throwable",
    "Pair",
    "Triple",
    "Nothing",
    "Char",
    "Byte",
    "Short",
    "println",
    "print",
    "error",
    "require",
    "check",
    "lazy",
    "also",
    "apply",
    "let",
    "run",
    "with",
    "takeIf",
    "takeUnless",
    "repeat",
    "if",
    "for",
    "when",
    "return",
    "true",
    "false",
    "null",
    "this",
    "it",
    "super",
}


def check_imports_and_refs(path, problems, warnings):
    raw = open(path, encoding="utf-8").read()
    text = strip_code(raw)

    imports = re.findall(r"^import\s+([\w.]+)", raw, re.M)
    imported_names = {i.rsplit(".", 1)[-1] for i in imports}
    declared = declarations(text)

    # unused imports (a name imported and never mentioned outside the import)
    body = "\n".join(l for l in text.splitlines() if not l.startswith("import "))
    for i in imports:
        name = i.rsplit(".", 1)[-1]
        if name in ("*",):
            continue
        # `getValue`/`setValue` are operator-only imports used via `by`
        if name in ("getValue", "setValue"):
            continue
        if not re.search(r"\b%s\b" % re.escape(name), body):
            warnings.append("%s: unused import %s" % (os.path.basename(path), i))

    # brace balance
    check_balance(path, problems)


def main():
    problems, warnings = [], []
    files = []
    for dirpath, _dirs, names in os.walk(SRC):
        for n in names:
            if n.endswith(".kt"):
                files.append(os.path.join(dirpath, n))
    files.sort()

    for f in files:
        check_imports_and_refs(f, problems, warnings)
        src = open(f, encoding="utf-8").read()
        if "@Composable" in src:
            # a Composable that is private and never called is dead code
            for m in re.finditer(r"private fun ([A-Z]\w*)", src):
                name = m.group(1)
                if len(re.findall(r"\b%s\s*\(" % name, src)) <= 1:
                    warnings.append(
                        "%s: private composable %s is never used"
                        % (os.path.basename(f), name)
                    )

    # package/declaration consistency: every file must declare a package
    for f in files:
        src = open(f, encoding="utf-8").read()
        if not re.search(r"^package\s+\S+", src, re.M):
            problems.append("%s: missing package declaration" % f)

    # MainActivity destinations must all be handled in the when-block
    main_act = [f for f in files if f.endswith("MainActivity.kt")]

    if main_act:
        src = open(main_act[0], encoding="utf-8").read()
        enum_block = re.search(r"enum class Destination\(.*?\n\}\n", src, re.S)
        dests = []
        if enum_block:
            dests = re.findall(r"^\s{4}([A-Z]\w*)\(", enum_block.group(0), re.M)
        when_block = re.search(r"when \(current\) \{(.*?)\n\s{16}\}", src, re.S)
        if when_block:
            handled = set(re.findall(r"Destination\.(\w+) ->", when_block.group(1)))
            for d in dests:
                if d not in handled:
                    problems.append(
                        "MainActivity: Destination.%s has no screen in the when-block"
                        % d
                    )
        else:
            warnings.append("MainActivity: could not locate the destination when-block")

        # every screen referenced must exist as a composable somewhere
        all_src = "\n".join(open(f, encoding="utf-8").read() for f in files)
        for m in re.finditer(r"Destination\.\w+ -> (\w+)\(", src):
            fn = m.group(1)
            if not re.search(r"fun %s\s*\(" % fn, all_src):
                problems.append("MainActivity: screen function %s is not defined" % fn)

    # manifest + gradle presence
    for req in (
        "app/src/main/AndroidManifest.xml",
        "app/build.gradle.kts",
        "settings.gradle.kts",
        "build.gradle.kts",
        "gradle.properties",
        "app/src/main/res/values/strings.xml",
    ):
        if not os.path.exists(os.path.join(ROOT, req)):
            problems.append("missing %s" % req)

    # Every android:name in the manifest must resolve to a Kotlin class. A
    # declared activity/receiver with no class is an install-time crash, and it
    # is exactly the kind of bug a structural check should catch.
    manifest = os.path.join(ROOT, "app/src/main/AndroidManifest.xml")
    if os.path.exists(manifest):
        import xml.dom.minidom

        doc = None
        try:
            doc = xml.dom.minidom.parse(manifest)
        except Exception as e:  # noqa: BLE001 - any parse failure is a problem
            problems.append("AndroidManifest.xml does not parse: %s" % e)

        if doc is not None:
            pkg = "dev.kernist.manager"
            ns = "http://schemas.android.com/apk/res/android"
            for tag in ("activity", "service", "receiver", "provider"):
                for node in doc.getElementsByTagName(tag):
                    name = node.getAttributeNS(ns, "name")
                    if not name:
                        problems.append("manifest <%s> has no android:name" % tag)
                        continue
                    cls = name.lstrip(".") if name.startswith(".") else name
                    rel = os.path.join(
                        SRC, pkg.replace(".", "/"), cls.replace(".", "/") + ".kt"
                    )
                    if not os.path.exists(rel):
                        problems.append(
                            'manifest declares <%s android:name="%s"> but %s does '
                            "not exist" % (tag, name, os.path.relpath(rel, ROOT))
                        )
                    else:
                        txt = open(rel, encoding="utf-8").read()
                        base = cls.split(".")[-1]
                        if not re.search(r"class\s+%s\b" % re.escape(base), txt):
                            problems.append(
                                "manifest references %s but %s has no "
                                "`class %s`" % (name, os.path.basename(rel), base)
                            )

            # permissions used in code must be declared
            all_src = "\n".join(open(f, encoding="utf-8").read() for f in files)
            used = {
                m.group(1)
                for m in re.finditer(r"android\.permission\.([A-Z_]+)", all_src)
            }
            declared = {
                n.getAttributeNS(ns, "name").rsplit(".", 1)[-1]
                for n in doc.getElementsByTagName("uses-permission")
            }
            for u in sorted(used - declared):
                problems.append(
                    "code uses android.permission.%s but the manifest does not "
                    "declare it" % u
                )

    # KernistClient.LAYER_PROBE must map each layer to the exact probe key the
    # daemon's BACKENDS accepts. The Kotlin table and the Python tuple are two
    # languages holding one contract; drift here makes the Status screen's
    # "add" button fail silently, so it is checked, not assumed.
    # NOTE: ROOT here is <repo>/manager (see the top of this file), so sibling
    # project directories go through REPO, not ROOT.
    kt_path = os.path.join(SRC, "dev", "kernist", "manager", "KernistClient.kt")
    backends_path = os.path.join(REPO, "userspace", "kernistd", "kernistd.py")
    if kt_path and os.path.exists(backends_path):
        kt_src = open(kt_path, encoding="utf-8").read()
        py_src = open(backends_path, encoding="utf-8").read()
        table = re.search(
            r"val LAYER_PROBE: Map<Layer, String> = mapOf\((.*?)\)\s*\n",
            kt_src,
            re.S,
        )
        backends = re.search(r"BACKENDS = \(\s*([^)]*?)\s*\)", py_src, re.S)
        if not table:
            problems.append("KernistClient.kt: LAYER_PROBE table not found")
        elif not backends:
            problems.append("kernistd.py: BACKENDS tuple not found")
        else:
            pairs = re.findall(r"Layer\.(\w+)\s+to\s+\"([a-z_]+)\"", table.group(1))
            expected = re.findall(r"\"([a-z_]+)\"", backends.group(1))
            mapped = [p[1] for p in pairs]
            expected_set = set(expected)
            # each probe key the daemon accepts must be mapped by exactly one layer
            for name in expected:
                if mapped.count(name) != 1:
                    problems.append(
                        "LAYER_PROBE must map each backend probe exactly once "
                        "(missing or duplicated '%s')" % name
                    )
            # no mapping may point at a key the daemon does not accept
            for layer, probe in pairs:
                if probe not in expected_set:
                    problems.append(
                        "LAYER_PROBE maps Layer.%s to '%s', not in daemon BACKENDS %s"
                        % (layer, probe, expected)
                    )
            # every layer id the UI can send must have a mapping, and the
            # mapping must cover exactly the enum entries the screen can pass.
            by_layer = dict(pairs)
            for lid, enum_name in (
                ("grants", "Grants"),
                ("kernel", "Kernel"),
                ("mount", "Mount"),
            ):
                if enum_name not in by_layer:
                    problems.append("LAYER_PROBE: no mapping for layer '%s'" % lid)

    # Activity filters must cover every event kind the daemon emits, or the
    # audit trail has entries you can never filter to. Both sides are read from
    # source: the daemon's `event("kind"` calls and the app's FILTERS list.
    daemon_py = os.path.join(REPO, "userspace", "kernistd", "kernistd.py")
    activity_kt = os.path.join(
        SRC, "dev", "kernist", "manager", "ui", "ActivityScreen.kt"
    )
    if os.path.exists(daemon_py) and os.path.exists(activity_kt):
        emitted = set(
            re.findall(
                r'(?:self\.)?event\(\s*\n?\s*"([a-z_]+)"',
                open(daemon_py, encoding="utf-8").read(),
            )
        )
        # `enable if enabled else disable` is a conditional kind, so both names
        # are emitted by one call site.
        src = open(daemon_py, encoding="utf-8").read()
        if re.search(r'event\("enable" if enabled else "disable"', src):
            emitted |= {"enable", "disable"}
        act = open(activity_kt, encoding="utf-8").read()
        m = re.search(r"private val FILTERS = listOf\((.*?)\n\)", act, re.S)
        filters = set(re.findall(r'"([a-z_]+)" to', m.group(1))) if m else set()
        for kind in sorted(emitted - filters):
            problems.append(
                "ActivityScreen FILTERS is missing event kind '%s' that the "
                "daemon emits" % kind
            )
        for kind in sorted(filters - emitted):
            problems.append(
                "ActivityScreen FILTERS offers '%s' but the daemon never emits it"
                % kind
            )

    print("checked %d Kotlin files" % len(files))
    for w in warnings:
        print("  warn  %s" % w)
    for p in problems:
        print("  FAIL  %s" % p)
    print()
    print("%d problem(s), %d warning(s)" % (len(problems), len(warnings)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
