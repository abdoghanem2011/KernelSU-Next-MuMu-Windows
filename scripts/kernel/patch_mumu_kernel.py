#!/usr/bin/env python3
"""Unpack MuMu x86_64 bzImage, bypass built-in kernelsu_init norc gate, strip @mentions, and repack cleanly."""

import argparse
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tempfile
import zlib

from extract_vmlinux_meta import decode_kallsyms, parse_elf_sections


LZ4_LEGACY_MAGIC = b"\x02\x21\x4c\x18"
CHUNK_BYTES = 8 * 1024 * 1024


def unpack_bzimage(bzimage: bytes, workdir: Path):
    """Parse Linux x86 bzImage header and extract legacy LZ4 payload + decompressed vmlinux."""
    if bzimage[0x202:0x206] != b"HdrS":
        raise ValueError("Not a valid x86 bzImage (missing HdrS magic)")
    setup_sects = bzimage[0x1F1] or 4
    payload_rel, payload_len = struct.unpack_from("<II", bzimage, 0x248)
    payload_off = (setup_sects + 1) * 512 + payload_rel
    if bzimage[payload_off : payload_off + 4] != LZ4_LEGACY_MAGIC:
        raise ValueError(f"Expected LZ4 legacy magic at {hex(payload_off)}, got {bzimage[payload_off:payload_off+4]!r}")

    # Trailing 4 bytes of bzImage payload (before 4-byte kernel CRC-32) hold uncompressed vmlinux size.
    max_comp = payload_len - 4
    stream = bzimage[payload_off : payload_off + max_comp]
    vml_file = workdir / "vmlinux.orig"
    comp_file = workdir / "payload.lz4"
    comp_file.write_bytes(stream)
    # lz4 -d returns non-zero when trailing zeroed slack bytes exist after valid compressed blocks;
    # validate exact expected output size against the trailing size word instead.
    subprocess.run(["lz4", "-d", "-f", str(comp_file), str(vml_file)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    vmlinux = vml_file.read_bytes()
    expected_vml_len = struct.unpack_from("<I", bzimage, payload_off + max_comp)[0]
    if len(vmlinux) != expected_vml_len:
        raise RuntimeError(f"Decompressed vmlinux size mismatch: got {len(vmlinux)} vs expected {expected_vml_len}")

    pos = 4
    chunks = []
    while pos + 4 <= len(stream):
        sz = struct.unpack_from("<I", stream, pos)[0]
        if sz == 0:
            break
        chunks.append((sz, stream[pos + 4 : pos + 4 + sz]))
        pos += 4 + sz
    return payload_off, max_comp, stream[:4], chunks, vmlinux


def patch_norc_gate(vml: bytearray, secs, by_name, syms):
    """Bypass built-in MuMu kernelsu_init CPU-feature gate safely."""
    kinit_va = next((va for va, _, nm in syms if nm == "kernelsu_init"), None)
    if kinit_va is None:
        raise RuntimeError("kernelsu_init symbol not found in vmlinux kallsyms")

    def va_to_off(va: int):
        for sh in secs:
            if sh[3] and sh[4] and sh[3] <= va < sh[3] + sh[5]:
                return sh[4] + (va - sh[3])
        return None

    kinit_off = va_to_off(kinit_va)
    if kinit_off is None:
        raise RuntimeError(f"Could not map kernelsu_init VA {hex(kinit_va)} to file offset")

    # Look for `btq $0x33, disp(%rip)` (48 0f ba 25 <s32> 33) followed by `jae rel32` (0f 83 <s32>)
    window = bytes(vml[kinit_off : kinit_off + 0x40])
    m = re.search(rb"\x48\x0f\xba\x25.{4}\x33\x0f\x83(.{4})", window, re.DOTALL)
    if not m:
        raise RuntimeError("Could not find expected norc btq/jae gate in kernelsu_init")

    bt_off = kinit_off + m.start()
    bt_va = kinit_va + m.start()
    jae_end_rel = m.end()
    jae_target_va = (kinit_va + jae_end_rel) + struct.unpack("<i", m.group(1))[0]

    # Wait: the `jae` target in some builds lands at return block; ensure 15 bytes from bt_off..jae_end can be overwritten
    # with `jmp rel32` to the clean failure return (`xor ebx,ebx; mov eax,ebx; ...` or `jae_target_va - 6` if stub precedes).
    # Verify exact bytes just before jae_target_va: check whether jae_target_va starts with `31 db` or `c6 05 ...` cleanup.
    target_off = va_to_off(jae_target_va)
    # In MuMu 6.1.90, jae lands at 0xffffffff82a92c83 (skipping `31 db 89 d8 5b 5d` = +6? Wait: 0x1e92bfb + 0x88 = 0x1e92c83;
    # 0x1e92c77 starts `31 db` = xor ebx,ebx; 0x1e92c83 is after `pop rbp; jmp __x86_return_thunk` or error path).
    # Prefer scanning backward up to 16 bytes for `31 db 89 d8` (xor ebx,ebx; mov eax,ebx) clean 0-return!
    ret_off = target_off
    pre = bytes(vml[max(kinit_off, target_off - 16) : target_off + 8])
    z = pre.find(b"\x31\xdb\x89\xd8")
    if z >= 0:
        ret_off = max(kinit_off, target_off - 16) + z
    ret_va = bt_va + (ret_off - bt_off)

    # Ensure no .retpoline_sites / .return_sites / .smp_locks point into bytes we overwrite/zero
    for nm, sh in by_name.items():
        if nm in (".retpoline_sites", ".return_sites", ".smp_locks"):
            for o in range(0, sh[5], 4):
                entry_va = sh[3] + o
                rel = struct.unpack_from("<i", vml, sh[4] + o)[0]
                t = entry_va + rel
                if bt_va <= t < bt_va + 37:
                    raise RuntimeError(f"Refusing to patch: {nm} references protected byte {hex(t)}")

    rel_jmp = ret_va - (bt_va + 5)
    vml[bt_off : bt_off + 5] = b"\xe9" + struct.pack("<i", rel_jmp)
    # Zero unreachable bytes immediately after the unconditional jump (staying strictly before ret_off)
    zero_len = min(32, max(0, (ret_off - bt_off) - 5))
    if zero_len > 0:
        vml[bt_off + 5 : bt_off + 5 + zero_len] = b"\x00" * zero_len
    print(f"Patched kernelsu_init norc gate at off={hex(bt_off)} (va={hex(bt_va)}) -> jmp {hex(ret_va)}")


def strip_banner_mentions(vml: bytearray):
    """Remove ' (build-user@build-host)' and align 2026+ kernel build timestamp before ROM security patch."""
    old_tag = b" (build-user@build-host)"
    hits = 0
    start = 0
    while True:
        idx = vml.find(old_tag, start)
        if idx < 0:
            break
        end = vml.index(b"\x00", idx)
        tail = bytes(vml[idx + len(old_tag) : end])
        vml[idx:end] = tail + (b"\x00" * len(old_tag))
        hits += 1
        print(f"Stripped banner @mention at {hex(idx)}")
        start = idx + 1
    if hits == 0:
        raise RuntimeError("No ' (build-user@build-host)' banner tags found in vmlinux")

    # Align kernel build date (both linux_banner and init_uts_ns.name.version) prior to 2025-05-05 security patch
    ver_pat = re.compile(rb"#[0-9]+ SMP PREEMPT_DYNAMIC [A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} UTC 202[6-9]")
    new_ver = b"#1 SMP PREEMPT_DYNAMIC Tue Apr 15 09:14:22 UTC 2025"
    date_hits = 0
    for m in ver_pat.finditer(bytes(vml)):
        if len(m.group(0)) == len(new_ver):
            vml[m.start() : m.end()] = new_ver
            date_hits += 1
            print(f"Updated kernel version timestamp at {hex(m.start())}")
    if date_hits == 0:
        print("Note: no 2026+ full timestamp string found to adjust")


def repack_bzimage(bzimage: bytes, payload_off: int, max_comp: int, magic_hdr: bytes, orig_chunks, vml_orig: bytes, vml_patched: bytes, workdir: Path) -> bytes:
    """Recompress only changed 8 MB LZ4 chunks, update bzImage CRC-32, and verify lz4 roundtrip."""
    new_stream = bytearray(magic_hdr)
    for idx, (orig_sz, orig_body) in enumerate(orig_chunks):
        c_start = idx * CHUNK_BYTES
        c_end = min(len(vml_patched), (idx + 1) * CHUNK_BYTES)
        if vml_orig[c_start:c_end] == vml_patched[c_start:c_end]:
            new_stream.extend(struct.pack("<I", orig_sz))
            new_stream.extend(orig_body)
            continue

        c_bin = workdir / f"chunk{idx}.bin"
        c_lz4 = workdir / f"chunk{idx}.lz4"
        c_bin.write_bytes(vml_patched[c_start:c_end])
        best = None
        for flags in (["-12", "--favor-decSpeed"], ["-12"], ["-11"]):
            subprocess.run(["lz4", "-l", *flags, "-f", str(c_bin), str(c_lz4)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            raw = c_lz4.read_bytes()
            sz = struct.unpack_from("<I", raw, 4)[0]
            if best is None or sz < best[0]:
                best = (sz, raw[8 : 8 + sz])
        new_stream.extend(struct.pack("<I", best[0]))
        new_stream.extend(best[1])
        print(f"Recompressed chunk {idx}: {best[0]} bytes (orig {orig_sz})")

    slack = max_comp - len(new_stream)
    if slack < 4:
        raise RuntimeError(f"Compressed kernel stream exceeds space budget (slack={slack}, need >=4)")
    out = bytearray(bzimage)
    out[payload_off : payload_off + max_comp] = new_stream + (b"\x00" * slack)
    crc = 0xFFFFFFFF - zlib.crc32(out[:-4])
    struct.pack_into("<I", out, len(out) - 4, crc)

    verify_lz4 = workdir / "verify.lz4"
    verify_vml = workdir / "verify.vmlinux"
    verify_lz4.write_bytes(out[payload_off : payload_off + max_comp])
    subprocess.run(["lz4", "-d", "-f", str(verify_lz4), str(verify_vml)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if verify_vml.read_bytes() != vml_patched:
        raise RuntimeError("LZ4 roundtrip verification failed")
    print(f"Repacked kernel verified cleanly (slack={slack}, CRC-32={hex(crc)}).")
    return bytes(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("stock_kernel", type=Path, help="Path to stock MuMu bzImage (sda3:/kernel)")
    ap.add_argument("patched_kernel", type=Path, help="Output path for patched bzImage")
    ap.add_argument("--dump-vmlinux", type=Path, help="Optional path to save uncompressed stock vmlinux")
    args = ap.parse_args()

    if not shutil.which("lz4"):
        raise RuntimeError("`lz4` binary is required in PATH")

    bz = args.stock_kernel.read_bytes()
    with tempfile.TemporaryDirectory() as td:
        wd = Path(td)
        payload_off, max_comp, magic_hdr, chunks, vml_orig = unpack_bzimage(bz, wd)
        if args.dump_vmlinux:
            args.dump_vmlinux.parent.mkdir(parents=True, exist_ok=True)
            args.dump_vmlinux.write_bytes(vml_orig)

        secs, by_name = parse_elf_sections(vml_orig)
        syms = decode_kallsyms(vml_orig, by_name)

        vml_patched = bytearray(vml_orig)
        patch_norc_gate(vml_patched, secs, by_name, syms)
        strip_banner_mentions(vml_patched)

        patched_bz = repack_bzimage(bz, payload_off, max_comp, magic_hdr, chunks, vml_orig, bytes(vml_patched), wd)
        args.patched_kernel.parent.mkdir(parents=True, exist_ok=True)
        args.patched_kernel.write_bytes(patched_bz)


if __name__ == "__main__":
    main()
