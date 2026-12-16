#!/usr/bin/env python3
"""Extract Module.symvers and decoded_kallsyms.txt dynamically from an uncompressed x86_64 vmlinux ELF."""

import argparse
from pathlib import Path
import struct


def parse_elf_sections(vml: bytes):
    """Parse ELF64 section headers from vmlinux."""
    if vml[:4] != b"\x7fELF" or vml[4] != 2:
        raise ValueError("Input is not a 64-bit ELF vmlinux")
    e_shoff = struct.unpack_from("<Q", vml, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", vml, 58)
    secs = []
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", vml, e_shoff + i * e_shentsize)
        secs.append(sh)
    shstr_off, shstr_size = secs[e_shstrndx][4], secs[e_shstrndx][5]
    shstr = vml[shstr_off : shstr_off + shstr_size]
    by_name = {}
    for sh in secs:
        end = shstr.find(b"\x00", sh[0])
        name = shstr[sh[0] : end if end >= 0 else len(shstr)].decode("ascii", errors="replace")
        by_name[name] = sh
    return secs, by_name


def extract_symvers(vml: bytes, secs, by_name) -> str:
    """Reconstruct Module.symvers from __ksymtab/__kcrctab and *_gpl sections."""
    def va_to_off(va: int):
        for sh in secs:
            sh_addr, sh_off, sh_size = sh[3], sh[4], sh[5]
            if sh_addr and sh_off and sh_addr <= va < sh_addr + sh_size:
                return sh_off + (va - sh_addr)
        return None

    def read_cstr(va: int):
        off = va_to_off(va)
        if off is None:
            return None
        end = vml.find(b"\x00", off)
        return vml[off:end].decode("ascii", errors="replace")

    lines = []
    for tab_name, crc_name, export_type in (
        ("__ksymtab", "__kcrctab", "EXPORT_SYMBOL"),
        ("__ksymtab_gpl", "__kcrctab_gpl", "EXPORT_SYMBOL_GPL"),
    ):
        tab = by_name.get(tab_name)
        crc_sec = by_name.get(crc_name)
        if not tab or not crc_sec:
            continue
        count = tab[5] // 12
        if crc_sec[5] // 4 != count:
            raise ValueError(f"{tab_name} ({count}) != {crc_name} ({crc_sec[5] // 4})")
        for i in range(count):
            e_off = tab[4] + i * 12
            e_va = tab[3] + i * 12
            _, name_rel, ns_rel = struct.unpack_from("<iii", vml, e_off)
            name = read_cstr(e_va + 4 + name_rel)
            ns = read_cstr(e_va + 8 + ns_rel) if ns_rel else ""
            crc = struct.unpack_from("<I", vml, crc_sec[4] + i * 4)[0]
            line = f"0x{crc:08x}\t{name}\tvmlinux\t{export_type}"
            if ns:
                line += f"\t{ns}"
            lines.append(line + "\n")
    return "".join(lines)


def find_kallsyms_tables(ro_data: bytes, text_va: int):
    """Locate kallsyms_token_table, kallsyms_token_index, kallsyms_relative_base, and kallsyms_num_syms."""
    tt_off = ti_off = None
    for off in range(0, len(ro_data) - 512, 8):
        if ro_data[off : off + 2] != b"\x00\x00":
            continue
        vals = struct.unpack_from("<256H", ro_data, off)
        if vals[0] == 0 and vals[-1] > 400 and all(vals[i] < vals[i + 1] <= vals[i] + 32 for i in range(255)):
            for s in range(max(0, off - 4096), max(0, off - 400), 8):
                parts = ro_data[s:off].rstrip(b"\x00").split(b"\x00")
                if len(parts) == 256 and all(1 <= len(p) <= 32 and all(32 <= c < 127 for c in p) for p in parts):
                    tt_off, ti_off = s, off
                    break
        if tt_off is not None:
            break
    if tt_off is None:
        raise RuntimeError("Could not locate kallsyms_token_table in .rodata")

    target = struct.pack("<Q", text_va)
    rel_base_off = num_syms = None
    for off in range(max(0, tt_off - 4_000_000), tt_off, 8):
        if ro_data[off : off + 8] == target:
            ns = struct.unpack_from("<I", ro_data, off + 8)[0]
            if 10_000 < ns < 500_000:
                rel_base_off, num_syms = off, ns
                break
    if rel_base_off is None:
        raise RuntimeError("Could not locate kallsyms_relative_base before kallsyms_token_table")
    return tt_off, ti_off, rel_base_off, num_syms


def decode_kallsyms(vml: bytes, by_name) -> list[tuple[int, str, str]]:
    """Decode Linux 6.1 CONFIG_KALLSYMS_BASE_RELATIVE symbol table from .rodata."""
    text_sec = by_name[".text"]
    ro_sec = by_name[".rodata"]
    text_va = text_sec[3]
    ro_data = vml[ro_sec[4] : ro_sec[4] + ro_sec[5]]

    tt_off, ti_off, rel_base_off, num_syms = find_kallsyms_tables(ro_data, text_va)
    tokens = [p.decode("ascii") for p in ro_data[tt_off:ti_off].rstrip(b"\x00").split(b"\x00")]

    offs_size = ((num_syms * 4) + 7) & ~7
    offs_start = rel_base_off - offs_size
    offsets = struct.unpack_from(f"<{num_syms}i", ro_data, offs_start)

    pos = rel_base_off + 16
    syms = []
    for i in range(num_syms):
        length = ro_data[pos]
        pos += 1
        if length & 0x80:
            length = (length & 0x7F) | (ro_data[pos] << 7)
            pos += 1
        name = "".join(tokens[b] for b in ro_data[pos : pos + length])
        pos += length
        o = offsets[i]
        va = o if o >= 0 else (text_va - 1 - o)
        syms.append((va, name[0], name[1:]))
    return syms


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("vmlinux", type=Path, help="Path to uncompressed vmlinux ELF")
    ap.add_argument("--symvers", type=Path, required=True, help="Output Module.symvers path")
    ap.add_argument("--kallsyms", type=Path, required=True, help="Output decoded kallsyms.txt path")
    args = ap.parse_args()

    vml = args.vmlinux.read_bytes()
    secs, by_name = parse_elf_sections(vml)

    symvers_txt = extract_symvers(vml, secs, by_name)
    args.symvers.parent.mkdir(parents=True, exist_ok=True)
    args.symvers.write_text(symvers_txt, encoding="utf-8")

    syms = decode_kallsyms(vml, by_name)
    args.kallsyms.parent.mkdir(parents=True, exist_ok=True)
    args.kallsyms.write_text(
        "".join(f"{va:016x} {t} {nm}\n" for va, t, nm in syms), encoding="utf-8"
    )
    print(f"Extracted {len(symvers_txt.splitlines())} symvers entries and {len(syms)} kallsyms symbols.")


if __name__ == "__main__":
    main()
