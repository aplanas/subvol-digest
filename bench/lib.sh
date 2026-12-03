# SPDX-License-Identifier: GPL-3.0-or-later
# shellcheck shell=bash
#
# Measurement code shared by the bench scripts.  Source it after
# setting N (MiB written and read) and RUNS (runs for each setup).
#
# Each run writes N MiB of random data, with fsync at the end, then
# drops the caches and reads it back with direct I/O.  For each run it
# records:
#
# - the speed, in MB/s,
# - the CPU time used per GB, in seconds, of all the CPUs and the
#   kernel threads (crypto and checksum work runs in kernel threads),
# - the steal time: the time that other VMs took from the CPUs.

# Random data in RAM, written in every test.  Zeros could be detected
# and skipped by a lower layer.  Reading this file from RAM costs a bit
# of CPU, the same for every setup
RAND=/dev/shm/bench-random

make_random() {
    head -c $((N * 1024 * 1024)) /dev/urandom > "$RAND"
}

remove_random() {
    rm -f "$RAND"
}

# Busy and steal time of all the CPUs, in ticks
cpu_ticks() {
    awk '/^cpu / {print $2 + $3 + $4 + $7 + $8, $9}' /proc/stat
}

# Run a command, and print "MB/s CPU-seconds-per-GB steal-percent"
measure() {
    local t0 t1 c0 s0 c1 s1
    read -r c0 s0 < <(cpu_ticks)
    t0=$(date +%s.%N)
    "$@" || return 1
    t1=$(date +%s.%N)
    read -r c1 s1 < <(cpu_ticks)
    awk -v n="$N" -v t0="$t0" -v t1="$t1" -v c=$((c1 - c0)) -v s=$((s1 - s0)) \
        -v hz="$(getconf CLK_TCK)" -v cpus="$(nproc)" 'BEGIN {
        t = t1 - t0; bytes = n * 1048576
        printf "%.1f %.3f %.2f\n", bytes / t / 1e6, (c / hz) / (bytes / 1e9), 100 * s / (t * hz * cpus)
    }'
}

write_data() {  # target
    dd if="$RAND" of="$1" bs=1M count="$N" conv=fsync status=none
}

read_data() {  # target
    dd if="$1" of=/dev/null bs=1M count="$N" iflag=direct status=none
}

# Write and read TARGET (a file or a block device) RUNS times, and
# print one line: average speed (minimum-maximum), CPU time per GB, for
# writes and reads, and the steal time
run_rw() {  # name target
    local name=$1 target=$2 results=""
    for _ in $(seq "$RUNS"); do
        if [ ! -b "$target" ]; then rm -f "$target"; fi
        sync
        results+="w $(measure write_data "$target")"$'\n'
        echo 3 > /proc/sys/vm/drop_caches
        results+="r $(measure read_data "$target")"$'\n'
    done
    printf "%s" "$results" | awk -v name="$name" '
        { n[$1]++; sp[$1] += $2; cpu[$1] += $3; steal += $4
          if (!($1 in min) || $2 < min[$1]) min[$1] = $2
          if ($2 > max[$1]) max[$1] = $2 }
        END {
            printf "%-44s write %6.0f MB/s (%4.0f-%4.0f) %6.2f cpu-s/GB | read %6.0f MB/s (%4.0f-%4.0f) %6.2f cpu-s/GB | steal %4.1f%%\n",
                name, sp["w"] / n["w"], min["w"], max["w"], cpu["w"] / n["w"],
                sp["r"] / n["r"], min["r"], max["r"], cpu["r"] / n["r"], steal / NR
        }'
}
