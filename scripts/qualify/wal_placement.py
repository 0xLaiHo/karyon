"""Measure WAL overwrite latency on mounted, expendable scratch directories.

Use one directory per independent filesystem. Never formats devices or changes
the layout of a running cluster. Each sample includes one fdatasync.
"""
import argparse
import json
import os
from pathlib import Path
import statistics
import tempfile
import time

SIZES = (930, 3487, 8191)
PERIODS_US = (0, 500, 1000)
ROUNDS = 8
COUNT = 128


def trial(directory, size=8191, count=COUNT, period_us=0):
    data = os.urandom(size)
    with tempfile.TemporaryFile(dir=directory) as fp:
        fd = fp.fileno()
        total = count * size
        if os.write(fd, os.urandom(total)) != total:
            raise IOError("short prefill")
        os.fsync(fd)
        samples = []
        due = time.monotonic_ns()
        for i in range(count):
            if period_us:
                delay = due - time.monotonic_ns()
                if delay > 0:
                    time.sleep(delay / 1e9)
            start = time.monotonic_ns()
            if os.pwrite(fd, data, i * size) != size:
                raise IOError("short overwrite")
            os.fdatasync(fd)
            samples.append(time.monotonic_ns() - start)
            due = start + period_us * 1000
        if os.pread(fd, total, 0) != data * count:
            raise IOError("scratch data mismatch")
    return samples


def scores(samples):
    return {name: statistics.median(sorted(row)[(95 * len(row) - 1) // 100] for row in rows)
            for name, rows in samples.items()}


def tail_cost(samples):
    def cost(rows):
        flat = sorted(t for row in rows for t in row)
        return statistics.mean(flat[-((len(flat) + 99) // 100):])
    return {name: cost(rows) for name, rows in samples.items()}


def placement(profiles, eligible):
    """Minimize the worst mean of the slowest 1% across all cadences."""
    labels = set(profiles['0'])
    eligible = set(eligible)
    if len(labels) != 3 or not eligible or not eligible <= labels:
        raise ValueError("expected three devices and at least one eligible WAL device")
    if set(profiles) != set(map(str, PERIODS_US)):
        raise ValueError("incomplete set of rates")
    worst = dict.fromkeys(labels, 0)
    for samples in profiles.values():
        if set(samples) != labels:
            raise ValueError("missing device")
        for rows in samples.values():
            if len(rows) != ROUNDS * len(SIZES) or any(
                len(row) != COUNT or any(type(t) is not int or t <= 0 for t in row) for row in rows
            ):
                raise ValueError("incomplete overwrite samples")
        for name, cost in tail_cost(samples).items():
            worst[name] = max(worst[name], cost)
    rank = sorted(labels, key=lambda name: (worst[name], name))
    wal = next(key for key in rank if key in eligible)
    rank.remove(wal)
    return {'wal': wal, 'projection': rank[0], 'snapshot': rank[1]}, worst


def probe(roots, eligible):
    if len(roots) != 3 or len({path.stat().st_dev for path in roots.values()}) != 3:
        raise ValueError("use three separate scratch filesystems")
    profiles = {str(p): {d: [] for d in roots} for p in PERIODS_US}
    for path in roots.values():
        trial(path, count=24)
    for i in range(ROUNDS):
        for p in PERIODS_US[i % 3:] + PERIODS_US[:i % 3]:
            for size in SIZES:
                for label in list(roots)[::1 if i % 2 == 0 else -1]:
                    profiles[str(p)][label].append(trial(roots[label], size, COUNT, p))
    assignment, worst = placement(profiles, eligible)
    return dict(assignment=assignment, eligible=sorted(eligible), sizes=SIZES, profiles=profiles,
                worst_tail_ns=worst, median_p95_ns=scores(profiles['0']),
                tail_ns=tail_cost(profiles['0']))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('roots', nargs=3, type=Path, metavar='DIR')
    parser.add_argument('--wal-candidate', type=int, choices=(1, 2, 3), action='append',
                        help='one-based scratch directory number eligible for WAL, repeatable')
    args = parser.parse_args()
    fields = {str(i): path for i, path in enumerate(args.roots, 1)}
    result = probe(fields, list(map(str, args.wal_candidate)) if args.wal_candidate else fields)
    print(json.dumps(dict(directories=fields, **result), default=str))
