"""Summarise a harness resources.json (goroutines and heap over a run) as
Markdown, for a soak run's job summary."""
import json
import sys

data = json.load(open(sys.argv[1]))
s = data["samples"]
leak = data["leak"]
print("## Resources\n")
print("| Elapsed (min) | Goroutines | Heap (MB) | Sys (MB) |")
print("| --- | --- | --- | --- |")
step = max(1, len(s) // 20)
for x in s[::step] + ([s[-1]] if (len(s) - 1) % step else []):
    print(f"| {x['elapsed_s'] / 60:.1f} | {x['goroutines']} | {x['heap_mb']:.1f} | {x['sys_mb']:.1f} |")
print(f"\nIdle goroutines {leak['goroutines_before']} -> {leak['goroutines_after']}, "
      f"idle heap {leak['heap_before_mb']:.1f} -> {leak['heap_after_mb']:.1f} MB")
