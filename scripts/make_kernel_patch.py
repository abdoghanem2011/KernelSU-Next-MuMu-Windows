#!/usr/bin/env python3
"""Create a compact GZip-compressed hunk delta (kernel.kpatch) from stock kernel to patched kernel."""

import argparse
import gzip
import hashlib
from pathlib import Path
import struct

MAGIC = b"KPATCH01"


def build_hunks(orig: bytes, patched: bytes, context_gap: int = 64):
    """Collect changed byte spans, merging nearby differences separated by <= context_gap bytes."""
    if len(orig) != len(patched):
        raise ValueError(f"Kernel size mismatch: {len(orig)} vs {len(patched)}")
    spans = []
    i = 0
    n = len(orig)
    while i < n:
        if orig[i] != patched[i]:
            start = i
            end = i + 1
            while end < n:
                if orig[end] != patched[end]:
                    end += 1
                else:
                    next_diff = end + 1
                    while next_diff < n and next_diff - end <= context_gap and orig[next_diff] == patched[next_diff]:
                        next_diff += 1
                    if next_diff < n and next_diff - end <= context_gap:
                        end = next_diff + 1
                    else:
                        break
            spans.append((start, patched[start:end]))
            i = end
        else:
            i += 1
    return spans


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("stock_kernel", type=Path)
    ap.add_argument("patched_kernel", type=Path)
    ap.add_argument("output_kpatch", type=Path)
    args = ap.parse_args()

    orig = args.stock_kernel.read_bytes()
    patched = args.patched_kernel.read_bytes()
    spans = build_hunks(orig, patched)

    buf = bytearray()
    buf.extend(MAGIC)
    buf.extend(hashlib.sha256(orig).digest())
    buf.extend(hashlib.sha256(patched).digest())
    buf.extend(struct.pack("<QQI", len(orig), len(patched), len(spans)))
    for off, raw in spans:
        gz = gzip.compress(raw, compresslevel=9, mtime=0)
        buf.extend(struct.pack("<III", off, len(raw), len(gz)))
        buf.extend(gz)

    args.output_kpatch.parent.mkdir(parents=True, exist_ok=True)
    args.output_kpatch.write_bytes(bytes(buf))
    print(f"Wrote {args.output_kpatch} ({len(buf)} bytes, {len(spans)} hunk(s))")


if __name__ == "__main__":
    main()
