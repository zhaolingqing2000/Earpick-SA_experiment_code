"""Validate and summarize the Rust prototype's raw per-trial timing CSV."""
import csv
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

source = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "data/raw_rust_100.csv"
rows = list(csv.DictReader(source.open(newline="")))
required_sizes = (2, 4, 8, 16, 32, 64)
required_metrics = {"TS": {"r1", "r2", "combine_verify", "e2e"},
                    "SA": {"r1", "r2", "combine_verify", "e2e", "judge_invalid"}}
by_key = defaultdict(dict)
for row in rows:
    size = int(row["n"])
    trial = int(row["trial"])
    mode = row["mode"]
    metric = row["metric"]
    value = float(row["ms"])
    assert size in required_sizes and 0 <= trial < 100
    assert mode in required_metrics and metric in required_metrics[mode]
    assert value >= 0
    key = (size, mode, metric)
    assert trial not in by_key[key], (key, trial)
    by_key[key][trial] = value
assert len(rows) == 6 * 100 * 9, len(rows)
assert len(by_key) == 6 * 9
assert all(set(trials) == set(range(100)) for trials in by_key.values())

summary = {}
for (size, mode, metric), trials in sorted(by_key.items()):
    values = [trials[i] for i in range(100)]
    summary[f"{size}-{mode}-{metric}"] = {
        "mean_ms": statistics.mean(values),
        "sd_ms": statistics.stdev(values),
        "count": 100,
    }

out = source.with_suffix(".summary.json")
out.write_text(json.dumps({"source": str(source), "rows": len(rows), "summary": summary}, indent=2) + "\n")
for size in required_sizes:
    a = summary[f"{size}-TS-e2e"]
    b = summary[f"{size}-SA-e2e"]
    overhead = (b["mean_ms"] / a["mean_ms"] - 1) * 100
    print(f"{size:2d} & {a['mean_ms']:.2f} $\\pm$ {a['sd_ms']:.2f}"
          f" & {b['mean_ms']:.2f} $\\pm$ {b['sd_ms']:.2f} & {overhead:.1f}\\% \\\\")
print(f"validated {len(rows)} rows; wrote {out}", file=sys.stderr)
