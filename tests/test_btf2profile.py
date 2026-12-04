#!/usr/bin/env python3
"""Tests for tools/btf2profile.py using a hand-built BTF blob."""
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "tools"))
import btf2profile as b  # noqa: E402


class BlobBuilder:
    def __init__(self):
        self.strings = b"\0"
        self.types = b""
        self.next_id = 1

    def s(self, text):
        if not text:
            return 0
        off = len(self.strings)
        self.strings += text.encode() + b"\0"
        return off

    def add(self, name, kind, vlen, size_or_type, extra=b"", kflag=0):
        info = (kflag << 31) | (kind << 24) | vlen
        self.types += struct.pack("<3I", self.s(name), info, size_or_type) + extra
        tid = self.next_id
        self.next_id += 1
        return tid

    def struct(self, name, size, members, kind=b.KIND_STRUCT, kflag=0):
        extra = b"".join(struct.pack("<3I", self.s(n), t, off) for n, t, off in members)
        return self.add(name, kind, len(members), size, extra, kflag)

    def blob(self):
        hdr = struct.pack("<HBBI", b.BTF_MAGIC, 1, 0, 24)
        hdr += struct.pack("<4I", 0, len(self.types), len(self.types), len(self.strings))
        return hdr + self.types + self.strings


def build():
    bb = BlobBuilder()
    t_int = bb.add("int", b.KIND_INT, 0, 4, struct.pack("<I", 32))
    t_ptr = bb.add("", b.KIND_PTR, 0, 0)
    t_char = bb.add("char", b.KIND_INT, 0, 1, struct.pack("<I", 8))
    t_arr = bb.add("", b.KIND_ARRAY, 0, 0, struct.pack("<3I", t_char, t_int, 16))
    t_list = bb.struct("list_head", 16, [("next", t_ptr, 0), ("prev", t_ptr, 64)])
    # task_struct with pid inside an anonymous struct inside an anonymous union,
    # and a bitfield (kind_flag) member to exercise offset decoding.
    t_anon_s = bb.struct("", 8, [("pid", t_int, 0), ("tgid", t_int, 32)])
    t_anon_u = bb.struct("", 8, [("", t_anon_s, 0), ("pad", t_int, 0)], kind=b.KIND_UNION)
    bb.add("task_struct", b.KIND_FWD, 0, 0)  # forward decl must be ignored
    bb.struct("task_struct", 0x800, [
        ("flags", t_int, (1 << 24) | 0),  # 1-bit field at bit 0
        ("tasks", t_list, 0x100 * 8),
        ("mm", t_ptr, 0x150 * 8),
        ("", t_anon_u, 0x200 * 8),
        ("children", t_list, 0x210 * 8),
        ("sibling", t_list, 0x220 * 8),
        ("comm", t_arr, 0x300 * 8),
    ], kflag=1)
    bb.struct("mm_struct", 0x400, [("exe_file", t_ptr, 0x3a0 * 8)])
    t_path = bb.struct("path", 16, [("mnt", t_ptr, 0), ("dentry", t_ptr, 64)])
    t_const_path = bb.add("", b.KIND_CONST, 0, t_path)
    bb.struct("file", 0x100, [("f_path", t_const_path, 0x40 * 8)])
    t_qstr = bb.struct("qstr", 16, [("hash_len", t_int, 0), ("name", t_ptr, 64)])
    bb.struct("dentry", 0xc0, [("d_name", t_qstr, 0x20 * 8)])
    return bb.blob()


def main():
    failures = 0

    def check(cond, msg):
        nonlocal failures
        if not cond:
            failures += 1
            print("FAIL:", msg)

    btf = b.Btf(build())
    check(btf.offset("task_struct", "tasks") == 0x100, "tasks")
    check(btf.offset("task_struct", "pid") == 0x200, "pid through anonymous union/struct")
    check(btf.offset("task_struct", "tgid") == 0x204, "tgid")
    check(btf.offset("task_struct", "comm") == 0x300, "comm")
    check(btf.offset("file", "f_path.dentry") == 0x48, "nested through const")
    check(btf.offset("dentry", "d_name.name") == 0x28, "qstr name")
    try:
        btf.offset("task_struct", "nope")
        check(False, "missing member should raise")
    except b.BtfError:
        pass
    try:
        b.Btf(b"\0" * 40)
        check(False, "bad magic should raise")
    except b.BtfError:
        pass

    with tempfile.TemporaryDirectory() as d:
        smap = os.path.join(d, "System.map")
        with open(smap, "w") as f:
            f.write("ffffffff81000000 T _stext\nffffffff82000040 T entry_SYSCALL_64\n"
                    "ffffffff82002000 T _etext\nffffffff82400280 D sys_call_table\n"
                    "ffffffff83013940 D init_task\n")
        lines = b.build_profile(btf, b.read_system_map(smap), 462)
        text = "\n".join(lines)
        check("symbol.init_task = 0xffffffff83013940" in text, "init_task symbol")
        check("task_struct.pid = 0x200" in text, "profile pid")
        check("syscall_count = 462" in text, "syscall count")
        with open(smap, "w") as f:
            f.write("0000000000000000 T _stext\n0000000000000000 T _etext\n"
                    "0000000000000000 D sys_call_table\n0000000000000000 D init_task\n")
        try:
            b.read_system_map(smap)
            check(False, "zeroed kallsyms should raise")
        except b.BtfError:
            pass

    # Real kernel BTF, when the test machine has it: offsets must be plausible.
    real = "/sys/kernel/btf/vmlinux"
    if os.path.exists(real):
        with open(real, "rb") as f:
            kb = b.Btf(f.read())
        tasks = kb.offset("task_struct", "tasks")
        children = kb.offset("task_struct", "children")
        check(kb.offset("task_struct", "sibling") == children + 16, "real: sibling follows children")
        check(kb.offset("task_struct", "tgid") == kb.offset("task_struct", "pid") + 4, "real: tgid follows pid")
        check(0 < tasks < 0x2000, "real: tasks offset plausible")
        print(f"real BTF ok: tasks={tasks:#x} children={children:#x}")
    else:
        print("no /sys/kernel/btf/vmlinux here; skipped real-kernel check")

    print("btf2profile tests:", "FAILED" if failures else "ok")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
