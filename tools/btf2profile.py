#!/usr/bin/env python3
"""Generate a vmi-monitor kernel profile from the guest kernel's BTF and System.map.

Run this against files copied out of the *guest* (not the host):

    # inside the guest
    sudo cp /sys/kernel/btf/vmlinux /tmp/vmlinux.btf
    sudo cp /boot/System.map-$(uname -r) /tmp/System.map

    # on the host
    tools/btf2profile.py --btf vmlinux.btf --system-map System.map \
        --syscall-count 462 > guest.profile

BTF ships with most distribution kernels since about 5.4 (CONFIG_DEBUG_INFO_BTF).
Only the Python standard library is used.
"""
from __future__ import annotations

import argparse
import struct
import sys

BTF_MAGIC = 0xEB9F

KIND_INT, KIND_PTR, KIND_ARRAY, KIND_STRUCT, KIND_UNION = 1, 2, 3, 4, 5
KIND_ENUM, KIND_FWD, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST = 6, 7, 8, 9, 10
KIND_RESTRICT, KIND_FUNC, KIND_FUNC_PROTO, KIND_VAR, KIND_DATASEC = 11, 12, 13, 14, 15
KIND_FLOAT, KIND_DECL_TAG, KIND_TYPE_TAG, KIND_ENUM64 = 16, 17, 18, 19

MODIFIERS = {KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST, KIND_RESTRICT, KIND_TYPE_TAG}


class BtfError(Exception):
    pass


class Btf:
    """Minimal BTF reader: enough to find struct member offsets."""

    def __init__(self, data: bytes):
        if len(data) < 24:
            raise BtfError("file too small to be BTF")
        magic_le = struct.unpack_from("<H", data, 0)[0]
        if magic_le == BTF_MAGIC:
            self.e = "<"
        elif struct.unpack_from(">H", data, 0)[0] == BTF_MAGIC:
            self.e = ">"
        else:
            raise BtfError("bad BTF magic (is this /sys/kernel/btf/vmlinux?)")
        e = self.e
        hdr_len, type_off, type_len, str_off, str_len = struct.unpack_from(e + "5I", data, 4)
        base = hdr_len
        if base + type_off + type_len > len(data) or base + str_off + str_len > len(data):
            raise BtfError("BTF sections run past end of file")
        self.strings = data[base + str_off: base + str_off + str_len]
        self.types: list[tuple | None] = [None]  # type id 0 is void
        self._parse_types(data[base + type_off: base + type_off + type_len])
        self.by_name: dict[str, list[int]] = {}
        for tid, t in enumerate(self.types):
            if t and t[0] in (KIND_STRUCT, KIND_UNION) and t[1]:
                self.by_name.setdefault(t[1], []).append(tid)

    def name(self, off: int) -> str:
        end = self.strings.find(b"\0", off)
        if end < 0:
            raise BtfError("unterminated string")
        return self.strings[off:end].decode("utf-8", "replace")

    def _parse_types(self, buf: bytes) -> None:
        e, pos = self.e, 0
        while pos < len(buf):
            name_off, info, size_or_type = struct.unpack_from(e + "3I", buf, pos)
            pos += 12
            kind = (info >> 24) & 0x1F
            vlen = info & 0xFFFF
            kflag = info >> 31
            members = []
            if kind in (KIND_INT, KIND_VAR, KIND_DECL_TAG):
                pos += 4
            elif kind == KIND_ARRAY:
                pos += 12
            elif kind in (KIND_STRUCT, KIND_UNION):
                for _ in range(vlen):
                    m_name, m_type, m_off = struct.unpack_from(e + "3I", buf, pos)
                    pos += 12
                    bit_off = m_off & 0xFFFFFF if kflag else m_off
                    members.append((self.name(m_name), m_type, bit_off))
            elif kind in (KIND_ENUM, KIND_FUNC_PROTO):
                pos += 8 * vlen
            elif kind in (KIND_DATASEC, KIND_ENUM64):
                pos += 12 * vlen
            elif kind in (KIND_PTR, KIND_FWD, KIND_TYPEDEF, KIND_VOLATILE, KIND_CONST,
                          KIND_RESTRICT, KIND_FUNC, KIND_FLOAT, KIND_TYPE_TAG):
                pass
            else:
                raise BtfError(f"unknown BTF kind {kind}")
            self.types.append((kind, self.name(name_off), size_or_type, members))
        if pos != len(buf):
            raise BtfError("trailing bytes in BTF type section")

    def resolve(self, tid: int) -> int:
        seen = 0
        while tid and self.types[tid][0] in MODIFIERS:
            tid = self.types[tid][2]
            seen += 1
            if seen > 64:
                raise BtfError("modifier loop")
        return tid

    def struct_id(self, name: str) -> int:
        ids = [i for i in self.by_name.get(name, []) if self.types[i][0] == KIND_STRUCT]
        # Prefer the full definition: forward-declared duplicates have no members.
        ids.sort(key=lambda i: -len(self.types[i][3]))
        if not ids:
            raise BtfError(f"struct {name} not found in BTF")
        return ids[0]

    def member(self, tid: int, name: str) -> tuple[int, int] | None:
        """Return (byte offset, member type id), searching anonymous members too."""
        tid = self.resolve(tid)
        kind, _, _, members = self.types[tid]
        if kind not in (KIND_STRUCT, KIND_UNION):
            return None
        for m_name, m_type, bit_off in members:
            if m_name == name:
                if bit_off % 8:
                    raise BtfError(f"{name} is a bitfield")
                return bit_off // 8, m_type
        for m_name, m_type, bit_off in members:
            if m_name == "":
                found = self.member(m_type, name)
                if found:
                    return bit_off // 8 + found[0], found[1]
        return None

    def offset(self, struct_name: str, path: str) -> int:
        """Offset of a dotted member path, e.g. offset('file', 'f_path.dentry')."""
        tid, total = self.struct_id(struct_name), 0
        for part in path.split("."):
            found = self.member(tid, part)
            if found is None:
                raise BtfError(f"struct {struct_name}: no member '{path}'")
            off, tid = found
            total += off
        return total


def read_system_map(path: str) -> dict[str, int]:
    wanted = {"init_task", "sys_call_table", "_stext", "_etext", "entry_SYSCALL_64"}
    syms: dict[str, int] = {}
    with open(path, encoding="ascii", errors="replace") as f:
        for line in f:
            parts = line.split()
            if len(parts) >= 3 and parts[2] in wanted:
                syms[parts[2]] = int(parts[0], 16)
    missing = {"init_task", "sys_call_table", "_stext", "_etext"} - syms.keys()
    if missing:
        raise BtfError(f"{path}: missing symbols {sorted(missing)}")
    if all(v == 0 for v in syms.values()):
        raise BtfError(f"{path}: all addresses are zero (kallsyms read without root?)")
    return syms


def build_profile(btf: Btf, syms: dict[str, int] | None, syscall_count: int | None) -> list[str]:
    out = ["# vmi-monitor kernel profile, generated by tools/btf2profile.py"]
    if syms:
        for key in ("init_task", "sys_call_table", "_stext", "_etext", "entry_SYSCALL_64"):
            if key in syms:
                out.append(f"symbol.{key} = {syms[key]:#x}")
    fields = [
        ("task_struct.tasks", "task_struct", "tasks"),
        ("task_struct.pid", "task_struct", "pid"),
        ("task_struct.tgid", "task_struct", "tgid"),
        ("task_struct.comm", "task_struct", "comm"),
        ("task_struct.mm", "task_struct", "mm"),
        ("task_struct.children", "task_struct", "children"),
        ("task_struct.sibling", "task_struct", "sibling"),
        ("mm_struct.exe_file", "mm_struct", "exe_file"),
        ("file.f_path.dentry", "file", "f_path.dentry"),
        ("dentry.d_name.name", "dentry", "d_name.name"),
    ]
    for key, struct_name, path in fields:
        out.append(f"{key} = {btf.offset(struct_name, path):#x}")
    if syscall_count:
        out.append(f"syscall_count = {syscall_count}")
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--btf", required=True, help="guest /sys/kernel/btf/vmlinux")
    ap.add_argument("--system-map", help="guest System.map (or root-readable /proc/kallsyms copy taken with KASLR off)")
    ap.add_argument("--syscall-count", type=int,
                    help="entries in sys_call_table (NR_syscalls of the guest kernel; 462 on recent x86_64)")
    args = ap.parse_args(argv)
    try:
        with open(args.btf, "rb") as f:
            btf = Btf(f.read())
        syms = read_system_map(args.system_map) if args.system_map else None
        lines = build_profile(btf, syms, args.syscall_count)
    except (OSError, BtfError, struct.error) as exc:
        print(f"btf2profile: {exc}", file=sys.stderr)
        return 1
    if not args.system_map:
        lines.append("# symbol.* omitted: pass --system-map, or give vmi-monitor --system-map")
    if not args.syscall_count:
        lines.append("# syscall_count omitted: set it to the guest's NR_syscalls")
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
