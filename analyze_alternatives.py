"""Validate and summarize the four-mode Rust timing CSV (100 trials per cell)."""
import csv
import hashlib
import json
import statistics
import sys
from collections import defaultdict
from pathlib import Path

source = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "data/raw_auth_comparison_100.csv"
raw = source.read_bytes()
rows = list(csv.DictReader(raw.decode().splitlines()))
sizes = (2, 4, 8, 16, 32, 64)
modes = ("TS", "SA", "SH", "EP")
metrics = {"TS": {"r1", "r2", "combine_verify", "e2e"},
           **{x: {"r1", "r2", "combine_verify", "e2e", "judge_invalid"} for x in modes[1:]}}
values = defaultdict(dict)
for row in rows:
    n, trial, order, seed = (int(row[x]) for x in ("n", "trial", "order", "seed"))
    mode, metric, ms = row["mode"], row["metric"], float(row["ms"])
    assert n in sizes and 0 <= trial < 100 and 0 <= order < 4
    assert mode in modes and metric in metrics[mode]
    assert modes[(order + trial + 5) % 4] == mode
    assert seed == 20261208 + n * 10000 + trial + 5
    assert ms >= 0 and ms < 1e6
    key = (n, mode, metric)
    assert trial not in values[key], (key, trial)
    values[key][trial] = ms
assert len(rows) == 6 * 100 * 19, len(rows)
assert len(values) == 6 * 19
assert all(set(x) == set(range(100)) for x in values.values())
for n in sizes:
    for mode in modes:
        for trial in range(100):
            a, b, c, total = (values[n, mode, metric][trial] for metric in ("r1", "r2", "combine_verify", "e2e"))
            assert abs(a + b + c - total) < 0.00001

summary = {}
for (n, mode, metric), trial_values in sorted(values.items()):
    series = [trial_values[i] for i in range(100)]
    summary[f"{n}-{mode}-{metric}"] = {
        "mean_ms": statistics.mean(series),
        "sd_ms": statistics.stdev(series),
        "count": len(series),
    }
paired = {}
t_critical_99 = 1.9842169515  # Two-sided 95% interval, 99 degrees of freedom.
for n in sizes:
    for mode in ("TS", "SH", "EP"):
        sa = values[n, "SA", "e2e"]
        control = values[n, mode, "e2e"]
        differences = [sa[trial] - control[trial] for trial in range(100)]
        mean = statistics.mean(differences)
        half_width = t_critical_99 * statistics.stdev(differences) / len(differences)**0.5
        paired[f"{n}-SA-minus-{mode}"] = {
            "mean_ms": mean,
            "ci95_ms": [mean - half_width, mean + half_width],
            "count": len(differences),
        }
result = {
    "source": str(source),
    "sha256": hashlib.sha256(raw).hexdigest(),
    "rows": len(rows),
    "summary": summary,
    "paired_e2e_differences": paired,
}
out = source.with_suffix(".summary.json")
out.write_text(json.dumps(result, indent=2) + "\n")
for n in sizes:
    cells = [summary[f"{n}-{mode}-e2e"]["mean_ms"] for mode in modes]
    judges = [summary[f"{n}-{mode}-judge_invalid"]["mean_ms"] for mode in modes[1:]]
    print(f"{n:2d}: e2e TS/SA/SH/EP = " + " / ".join(f"{x:.2f}" for x in cells) +
          "; judge SA/SH/EP = " + " / ".join(f"{x:.2f}" for x in judges))
print(f"validated {len(rows)} rows; SHA-256 {result['sha256']}; wrote {out}", file=sys.stderr)
