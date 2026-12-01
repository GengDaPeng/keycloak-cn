import re
import sys
from pathlib import Path

packets = Path(sys.argv[1]).read_text(encoding="utf-8")
# With tcpdump -vv, DNS response lines prefix the echoed question with "q:".
queries = []
for line in packets.splitlines():
    if " q:" in line:
        continue
    queries.extend(re.findall(r"\b[A-Z0-9_-]+\?\s+(\S+)", line, flags=re.I))
hostnames = {name.lower().rstrip(".") for name in queries}
local = {"postgres", "mock"}
if not local <= hostnames:
    raise SystemExit(f"DNS capture lacks positive controls (saw {sorted(hostnames)})")
unexpected = hostnames - local
if unexpected:
    raise SystemExit(f"Unexpected DNS queries: {sorted(unexpected)}")
print(f"PASS network namespace DNS: {len(queries)} internal queries, 0 external queries ({', '.join(sorted(hostnames))})")
