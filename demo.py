import json
from redact import process
kept, log = process(json.load(open("data/frames.json")))
for entry in log:
    detail = entry.get("why") or (", ".join(f"{k} x{v}" for k, v in entry["redacted"].items()) or "nothing sensitive")
    print(f"{entry['ts']} {entry['action']:7} {detail}")
print("\nWhat gets stored and indexed:")
for f in kept:
    print(f"  [{f['app']}] {f['text']}")
