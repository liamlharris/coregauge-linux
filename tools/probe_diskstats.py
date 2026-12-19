#!/usr/bin/env python3
"""Does /proc/diskstats move for fsync'd writes in this environment?
Writes 4MB chunks with fsync to /tmp, diffs diskstats before/after, and
prints per-device sector-written deltas. Also prints the device table.
"""
import os, time

def read_diskstats():
    out = {}
    with open("/proc/diskstats") as f:
        for line in f:
            p = line.split()
            if len(p) < 10:
                continue
            name = p[2]
            # field 6 (0-indexed) = sectors written
            try:
                out[name] = int(p[6])
            except ValueError:
                pass
    return out

before = read_diskstats()
print("devices:", sorted(before.keys())[:20])
path = "/tmp/ds_probe.bin"
chunk = b"\x00" * (4 * 1024 * 1024)
t0 = time.time()
with open(path, "wb") as f:
    for i in range(8):
        f.write(chunk)
        f.flush()
        os.fsync(f.fileno())
elapsed = time.time() - t0
after = read_diskstats()
os.remove(path)
print("wrote 32MB with fsync in %.2fs" % elapsed)
moved = []
for dev in sorted(set(before) | set(after)):
    d = after.get(dev, 0) - before.get(dev, 0)
    if d:
        moved.append((dev, d))
for dev, d in moved:
    print("  %-12s sectors_written += %d (%.1f MB)" % (dev, d, d * 512 / 1e6))
if not moved:
    print("  NO device moved — diskstats does not account these writes")
# root device identification
print("root device:", os.statvfs("/").f_files is not None and
      open("/proc/mounts").read().split("\n")[0].split()[0])