#!/usr/bin/env python3
import json, os, sys

path = sys.argv[1] if len(sys.argv) > 1 else ""
if not path or not os.path.isfile(path):
    print(json.dumps({"error": "usage: protected_dotnet_metadata.py <binary-or-dump>"}))
    raise SystemExit(2)
data = open(path, "rb").read(16 * 1024 * 1024)
needles = {
    "clr_header": b"BSJB" in data or b"#~" in data,
    "mz_pe": data.startswith(b"MZ") and b"PE\0\0" in data[:4096],
    "net_reactor": any(x in data for x in [b".NET Reactor", b"NecroBit", b"Powered by .NET Reactor"]),
    "strings_hint": [s.decode("utf-8", "ignore") for s in data.split(b"\0") if len(s) > 8][:200],
}
print(json.dumps({"path": os.path.abspath(path), "size": os.path.getsize(path), "metadata": needles}, ensure_ascii=False, indent=2))
