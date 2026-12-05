/*
 * scan.h - detection passes over a guest kernel memory view.
 */
#ifndef VMIMON_SCAN_H
#define VMIMON_SCAN_H

#include "findings.h"
#include "memsrc.h"
#include "profile.h"

#define SCAN_DEFAULT_MAX_TASKS 65536u

typedef struct {
    int check_syscalls;   /* syscall table + inline hook checks */
    int check_processes;  /* task list vs process tree cross-view */
    int check_exe;        /* comm vs executable name */
    uint32_t max_tasks;   /* safety limit on list walks */
    const char *baseline; /* optional syscall baseline file to compare against */
} scan_opts_t;

void scan_opts_default(scan_opts_t *o);

/* Profile with the KASLR slide applied to every symbol. */
typedef struct {
    kprofile_t p;
    int64_t slide;
} kview_t;

void kview_init(kview_t *kv, const kprofile_t *p, int64_t slide);

/* Derive the KASLR slide from the guest's IA32_LSTAR MSR, which holds the
 * runtime address of entry_SYSCALL_64. Returns -1 if the profile lacks
 * entry_SYSCALL_64 or the result is not a plausible, aligned slide. */
int kaslr_slide_from_lstar(const kprofile_t *p, uint64_t lstar, int64_t *slide, char *err,
                           size_t errlen);

/* Confirm the profile matches the guest: init_task must be PID 0 with a
 * "swapper" comm. Catches a wrong System.map, wrong offsets or wrong slide
 * before any detector runs on garbage. */
int scan_sanity_check(const memsrc_t *m, const kview_t *kv, char *err, size_t errlen);

/* Run every enabled pass. Findings and the process list go into r.
 * Returns 0 on success, -1 on a fatal error (message in err). */
int scan_run(const memsrc_t *m, const kview_t *kv, const scan_opts_t *o, report_t *r, char *err,
             size_t errlen);

/* Individual passes (exposed for tests). */
int scan_processes(const memsrc_t *m, const kview_t *kv, const scan_opts_t *o, report_t *r);
int scan_syscalls(const memsrc_t *m, const kview_t *kv, const scan_opts_t *o, report_t *r);

/* Syscall baseline: entries stored relative to _stext so they survive KASLR. */
int baseline_save(const char *path, const memsrc_t *m, const kview_t *kv, char *err, size_t errlen);

const char *syscall_name_x86_64(uint32_t nr);

#endif
