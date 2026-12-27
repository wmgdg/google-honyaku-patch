#!/usr/bin/env python3
"""Mozilla ルート証明書から BKS-V1 キーストアを作る。"""
import argparse
import hashlib
import pathlib
import re
import subprocess
import sys
import tempfile
import urllib.request

PEM_URL = "https://curl.se/ca/cacert.pem"
ROOT = pathlib.Path(__file__).resolve().parent.parent


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "tls12-patch-ci"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bcprov", required=True, help="bcprov の jar")
    ap.add_argument("--out", required=True)
    ap.add_argument("--pem", help="ダウンロードせずにこの PEM を使う")
    a = ap.parse_args()

    if a.pem:
        data = pathlib.Path(a.pem).read_bytes()
    else:
        data = fetch(PEM_URL)
        expected = fetch(PEM_URL + ".sha256").split()[0].decode()
        if hashlib.sha256(data).hexdigest() != expected:
            sys.exit("cacert.pem: SHA-256 mismatch")

    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)
    if len(blocks) < 50:
        sys.exit("too few certificates: %d" % len(blocks))

    bcprov = str(pathlib.Path(a.bcprov).resolve())
    out = pathlib.Path(a.out).resolve()
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        clean = pathlib.Path(tmp, "clean.pem")
        clean.write_bytes(b"\n".join(blocks) + b"\n")
        subprocess.run(["javac", "-encoding", "UTF-8", "-cp", bcprov, "-d", tmp, str(ROOT / "src/tools/MakeBks.java")], check=True)
        subprocess.run(["java", "-cp", bcprov + ":" + tmp, "MakeBks", str(clean), str(out)], check=True)


if __name__ == "__main__":
    main()
