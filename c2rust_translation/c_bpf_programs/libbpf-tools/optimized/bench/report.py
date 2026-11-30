#!/usr/bin/env python3
"""Turn a bench.py result file into a Markdown table.

usage: python3 report.py results/compare_final.json > results/summary.md
"""
import json
import math
import statistics
import sys


def geomean(xs):
    return math.exp(sum(math.log(x) for x in xs) / len(xs)) if xs else float("nan")


def main():
    d = json.load(open(sys.argv[1]))
    rows, errs = [], []
    for t, r in sorted(d.items()):
        if "error" in r or "speedup" not in r:
            errs.append((t, r.get("error", "no samples")[:160]))
            continue
        orig, opt = r["per_rep"]["orig"], r["per_rep"]["opt"]
        # spread: speedup computed per rep pair (rep i of orig vs rep i of opt)
        pair = [o / p for o, p in zip(orig, opt) if p]
        lo, hi = (min(pair), max(pair)) if pair else (float("nan"),) * 2
        events = sum(v["orig_cnt"] for v in r["programs"].values())
        rows.append((t, r["orig_ns_event"], r["opt_ns_event"], r["speedup"], lo, hi, events,
                     r["programs"]))
    rows.sort(key=lambda x: -x[3])
    print("| tool | original ns/event | optimized ns/event | speedup | per-rep range | events (orig) |")
    print("|---|---:|---:|---:|---:|---:|")
    for t, o, p, s, lo, hi, ev, _ in rows:
        print(f"| {t} | {o:.0f} | {p:.0f} | **{s:.2f}x** | {lo:.2f}-{hi:.2f} | {ev:,} |")
    sp = [x[3] for x in rows]
    print(f"\n{len(rows)} tools. Geometric-mean speedup **{geomean(sp):.2f}x**, "
          f"median {statistics.median(sp):.2f}x, min {min(sp):.2f}x, max {max(sp):.2f}x.")
    print("\n### Per program\n")
    print("| tool | program | orig ns/run | opt ns/run | speedup | runs (orig) |")
    print("|---|---|---:|---:|---:|---:|")
    for t, *_, progs in rows:
        for p, v in progs.items():
            print(f"| {t} | {p} | {v['orig_ns']:.0f} | {v['opt_ns']:.0f} | {v['speedup']:.2f}x | {v['orig_cnt']:,} |")
    if errs:
        print("\n### Not measured\n")
        for t, e in errs:
            print(f"- {t}: {e}")


if __name__ == "__main__":
    main()
