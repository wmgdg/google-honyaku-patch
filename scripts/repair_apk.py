#!/usr/bin/env python3
"""末尾(中央ディレクトリ)が欠けた APK をローカルファイルヘッダーから組み直す。
正常な APK はそのままコピーする。MANIFEST.MF があれば全ファイルの SHA1 を照合する。"""
import base64
import hashlib
import re
import shutil
import struct
import sys
import zipfile
import zlib


def recover(src, dst):
    d = open(src, "rb").read()
    pos, seen = 0, set()
    with zipfile.ZipFile(dst, "w") as z:
        while d[pos:pos + 4] == b"PK\x03\x04":
            _, flags, method, _, _, crc, csize, _, nlen, elen = struct.unpack("<HHHHHIIIHH", d[pos + 4:pos + 30])
            name = d[pos + 30:pos + 30 + nlen].decode("utf-8")
            start = pos + 30 + nlen + elen
            if method == 8:
                dec = zlib.decompressobj(-15)
                data = dec.decompress(d[start:])
                if not dec.eof:
                    sys.exit("truncated entry: " + name)
                end = len(d) - len(dec.unused_data)
            else:
                data = d[start:start + csize]
                end = start + csize
            if flags & 8:
                if d[end:end + 4] == b"PK\x07\x08":
                    end += 4
                crc = struct.unpack("<I", d[end:end + 4])[0]
                end += 12
            if zlib.crc32(data) != crc or name in seen:
                sys.exit("bad or duplicate entry: " + name)
            seen.add(name)
            z.writestr(name, data, compress_type=zipfile.ZIP_STORED if method == 0 else zipfile.ZIP_DEFLATED)
            pos = end


def verify(path):
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        for need in ("AndroidManifest.xml", "classes.dex", "resources.arsc"):
            if need not in names:
                sys.exit("missing " + need)
        if "META-INF/MANIFEST.MF" not in names:
            print("no MANIFEST.MF: completeness cannot be checked")
            return
        text = z.read("META-INF/MANIFEST.MF").decode("utf-8").replace("\r\n", "\n").replace("\n ", "")
        count = 0
        for name, digest in re.findall(r"Name: (.+)\nSHA1-Digest: (\S+)", text):
            if name not in names or base64.b64encode(hashlib.sha1(z.read(name)).digest()).decode() != digest:
                sys.exit("missing or modified: " + name)
            count += 1
        print("verified %d files against MANIFEST.MF" % count)


def main():
    src, dst = sys.argv[1], sys.argv[2]
    if zipfile.is_zipfile(src):
        shutil.copyfile(src, dst)
        print("input zip is intact")
    else:
        print("::warning::input APK is truncated; recovering from local headers")
        recover(src, dst)
    verify(dst)


if __name__ == "__main__":
    main()
