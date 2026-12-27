#!/usr/bin/env python3
"""Google 翻訳 2.3.1 (versionCode 61) の smali を書き換える。
件数は DEX 解析で確定した値。1件でも違えば何も書き込まずに失敗する。"""
import pathlib
import re
import sys

HOOK = "Lcom/patch/tls12/"
CLIENT = "Lorg/apache/http/impl/client/DefaultHttpClient;"

NEW_CLIENT = re.compile(r"(new-instance [vp]\d+, )" + re.escape(CLIENT))
INIT_CLIENT = re.compile(r"(invoke-direct(?:/range)? \{[^}]*\}, )" + re.escape(CLIENT) + r"(-><init>\(\)V)")
REQUEST = re.compile(
    r"^([ \t]*)(invoke-direct(?:/range)? \{([^}]*)\}, "
    r"Lorg/apache/http/client/methods/Http(Get|Post);-><init>\(Ljava/lang/String;\)V)", re.M)
SCHEME = re.compile(
    r"^([ \t]*)(invoke-direct(?:/range)? \{([^}]*)\}, "
    r"Lorg/apache/http/conn/scheme/Scheme;-><init>\(Ljava/lang/String;"
    r"Lorg/apache/http/conn/scheme/SocketFactory;I\)V)", re.M)
ON_CREATE = re.compile(r"(\.method public onCreate\(\)V\s*\n\s*\.(?:locals|registers) \d+\n)")

EXPECTED = {"new_client": 3, "init_client": 3, "get": 8, "post": 4, "scheme": 2, "app": 1}


def registers(spec):
    """'v0, v1' と 'v0 .. v3' の両形式をレジスタ名のリストにする。"""
    if ".." in spec:
        a, b = [s.strip() for s in spec.split("..")]
        return ["%s%d" % (a[0], i) for i in range(int(a[1:]), int(b[1:]) + 1)]
    return [s.strip() for s in spec.split(",")]


def static_call(indent, ranged, regs, target):
    if ranged:
        args = "{%s .. %s}" % (regs[0], regs[-1])
        op = "invoke-static/range"
    else:
        args = "{%s}" % ", ".join(regs)
        op = "invoke-static"
    return "%s%s %s, %s\n\n" % (indent, op, args, target)


def patch(text, counts):
    text, n = NEW_CLIENT.subn(r"\g<1>" + HOOK + "Tls12HttpClient;", text)
    counts["new_client"] += n
    text, n = INIT_CLIENT.subn(r"\g<1>" + HOOK + r"Tls12HttpClient;\g<2>", text)
    counts["init_client"] += n

    def request(m):
        indent, line, spec, kind = m.groups()
        url = registers(spec)[1]
        counts[kind.lower()] += 1
        call = static_call(indent, "/range" in line, [url],
                           HOOK + "Urls;->upgrade(Ljava/lang/String;)Ljava/lang/String;")
        return call + "%smove-result-object %s\n\n%s%s" % (indent, url, indent, line)

    def scheme(m):
        indent, line, spec = m.groups()
        regs = registers(spec)  # [this, name, factory, port]
        counts["scheme"] += 1
        call = static_call(
            indent, "/range" in line, regs[1:3],
            HOOK + "Tls12ApacheSocketFactory;->wrap(Ljava/lang/String;"
            "Lorg/apache/http/conn/scheme/SocketFactory;)Lorg/apache/http/conn/scheme/SocketFactory;")
        return call + "%smove-result-object %s\n\n%s%s" % (indent, regs[2], indent, line)

    text = REQUEST.sub(request, text)
    return SCHEME.sub(scheme, text)


def main():
    root = pathlib.Path(sys.argv[1])
    counts = dict.fromkeys(EXPECTED, 0)
    changed = {}
    for base in sorted(root.glob("smali*")):
        for f in sorted(base.glob("com/google/**/*.smali")):
            src = f.read_text(encoding="utf-8")
            if HOOK in src:
                sys.exit("already patched: %s" % f)
            out = patch(src, counts)
            if f.relative_to(base).as_posix() == "com/google/android/apps/translate/TranslateApplication.smali":
                out, n = ON_CREATE.subn(
                    r"\g<1>\n    invoke-static/range {p0 .. p0}, " + HOOK
                    + "Tls12Installer;->install(Landroid/content/Context;)V\n", out)
                counts["app"] += n
            if out != src:
                changed[f] = out
    if counts != EXPECTED:
        sys.exit("unexpected patch counts\n expected %s\n actual   %s" % (EXPECTED, counts))
    for f, out in changed.items():
        f.write_text(out, encoding="utf-8")
        print("patched", f.relative_to(root))
    print(counts)


if __name__ == "__main__":
    main()
