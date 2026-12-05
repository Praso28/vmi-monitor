/*
 * profile.h - what the monitor must know about the *guest* kernel build.
 *
 * Symbol addresses come from the guest's System.map (unrandomised, link-time
 * values); the KASLR slide is added at scan time. Structure offsets come from
 * the guest kernel's BTF or debug info (see tools/btf2profile.py).
 *
 * File format: one "key = value" per line, '#' starts a comment, values are
 * decimal or 0x-prefixed hex. Unknown keys are an error so typos are caught.
 */
#ifndef VMIMON_PROFILE_H
#define VMIMON_PROFILE_H

#include <stdint.h>
#include <stdio.h>

typedef struct {
    /* Symbols (link-time addresses, before KASLR). */
    uint64_t init_task;
    uint64_t sys_call_table;
    uint64_t stext;            /* _stext */
    uint64_t etext;            /* _etext */
    uint64_t entry_syscall_64; /* entry_SYSCALL_64, used to derive the KASLR slide; optional */

    /* struct task_struct */
    uint64_t task_tasks;
    uint64_t task_pid;
    uint64_t task_tgid;
    uint64_t task_comm;
    uint64_t task_mm;
    uint64_t task_children;
    uint64_t task_sibling;

    /* Executable path: mm->exe_file->f_path.dentry->d_name.name. Optional. */
    uint64_t mm_exe_file;
    uint64_t file_f_path_dentry; /* offsetof(file, f_path) + offsetof(path, dentry) */
    uint64_t dentry_d_name_name; /* offsetof(dentry, d_name) + offsetof(qstr, name) */

    uint32_t syscall_count; /* entries in sys_call_table (NR_syscalls) */

    unsigned have_exe_path : 1;
    unsigned have_entry_syscall : 1;
} kprofile_t;

/* Parse a profile file. On error, writes a message to err (if non-NULL)
 * and returns -1. */
int profile_load(const char *path, kprofile_t *p, char *err, size_t errlen);

/* Overlay symbol addresses from a guest System.map (or /proc/kallsyms copy
 * taken with KASLR disabled). Only the symbols above are read. */
int profile_load_system_map(const char *path, kprofile_t *p, char *err, size_t errlen);

/* Check that every required field is set. */
int profile_validate(const kprofile_t *p, char *err, size_t errlen);

void profile_write(FILE *out, const kprofile_t *p);

#endif
