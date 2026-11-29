#!/usr/bin/env python3
import json, os, sys

if len(sys.argv) != 2 or not os.path.isfile(sys.argv[1]):
    print(json.dumps({"error": "usage: dotnet_dump_extract.py <dump-or-binary>"}))
    raise SystemExit(2)
path, data = sys.argv[1], open(sys.argv[1], "rb").read()
markers = [{"name": n.decode(), "offset": i} for n in (b"BSJB", b"#~", b"mscorlib", b"System.Private.CoreLib") for i in [data.find(n)] if i >= 0]
print(json.dumps({"path": os.path.abspath(path), "size": len(data), "clr_markers": markers}, indent=2))
