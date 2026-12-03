#!/usr/bin/python3
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Cost of the guard hooks on common file operations.  Median of 5 runs.
#
# Usage: hook-bench.py LABEL   (run it with and without the BPF programs)
import os, statistics, sys, time
deep = "/usr/share/doc/packages"
for name in sorted(os.listdir(deep)):
    p = os.path.join(deep, name)
    if os.path.isdir(p):
        deep = p
        break
files = [f for f in os.listdir(deep) if os.path.isfile(os.path.join(deep, f))]
target = os.path.join(deep, files[0])
work = "/var/tmp/hookbench"
os.makedirs(work, exist_ok=True)

def t_stat():
    s = os.stat
    for _ in range(200_000):
        s(target)

def t_create():
    for i in range(20_000):
        p = f"{work}/f{i}"
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        os.write(fd, b"x")
        os.close(fd)
        os.unlink(p)

def t_open():
    for _ in range(100_000):
        fd = os.open(target, os.O_RDONLY)
        os.read(fd, 64)
        os.close(fd)

label = sys.argv[1] if len(sys.argv) > 1 else "run"
out = []
for name, fn in [("stat 200k", t_stat), ("create+unlink 20k", t_create), ("open+read 100k", t_open)]:
    runs = []
    for _ in range(5):
        t0 = time.perf_counter(); fn(); runs.append(time.perf_counter() - t0)
    out.append(f"{name}: {statistics.median(runs):.3f} s")
print(f"{label:<28} " + " | ".join(out))
