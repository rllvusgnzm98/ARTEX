#!/usr/bin/env python3
import hashlib, json, os, sys

out = []
for path in sys.argv[1:]:
    if not os.path.isfile(path):
        continue
    h = hashlib.sha256()
    size = 0
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk); size += len(chunk)
    out.append({"path": os.path.abspath(path), "sha256": h.hexdigest(), "size_bytes": size})
print(json.dumps({"artifacts": out}, indent=2))
