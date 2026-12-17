# Reads conform.py's JSON report (argv[1]) and expected.md (argv[2]), prints
# each FAIL and WARN, and exits 1 if any is not listed. A listed row matches
# only its check, its status and a message containing its Message text, so a
# different failure under a listed check is still a regression.
import json
import re
import sys

ROW = re.compile(r"^\| `([a-z0-9_.-]+)` \| (FAIL|WARN) \| `([^`]+)` \|")

report = json.load(open(sys.argv[1]))
expected = [m.groups() for line in open(sys.argv[2]) if (m := ROW.match(line))]
if not expected:
    sys.exit(f"{sys.argv[2]} lists no rows")


def listed(result: dict) -> bool:
    return any(result["id"] == check and result["status"] == status and text in result["message"]
               for check, status, text in expected)


print("conformance: " + ", ".join(f"{n} {s.lower()}" for s, n in report["summary"].items()))
bad = 0
for result in report["results"]:
    if result["status"] in ("FAIL", "WARN"):
        ok = listed(result)
        bad += not ok
        print(f"  {result['status']} {result['id']} ({'expected' if ok else 'unexpected'}): {result['message'][:200]}")
sys.exit(1 if bad else 0)
