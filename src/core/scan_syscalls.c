/*
 * System call table integrity.
 *
 *  1. Every sys_call_table entry must point into the core kernel text
 *     [_stext, _etext). Loadable-module rootkits overwrite entries with
 *     pointers into module memory, which lies outside that range.
 *  2. The first instruction of each handler must not divert control out of
 *     kernel text (inline hook): jmp rel32, jmp [rip+x], movabs rax; jmp rax.
 *     A leading `call` out of text is how ftrace trampolines look, which both
 *     tracers and ftrace-based rootkits use, so it is reported at lower
 *     severity.
 *  3. Optionally, entries are compared with a baseline taken on a known-good
 *     boot, which also catches redirection to another function inside text.
 */
#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "scan.h"

/* Names for the x86_64 syscalls most often targeted by rootkits and the
 * common ones around them. Others are printed by number. */
static const char *const NAMES[] = {
    [0] = "read",         [1] = "write",       [2] = "open",          [3] = "close",
    [4] = "stat",         [5] = "fstat",       [6] = "lstat",         [8] = "lseek",
    [9] = "mmap",         [10] = "mprotect",   [11] = "munmap",       [16] = "ioctl",
    [17] = "pread64",     [21] = "access",     [39] = "getpid",       [41] = "socket",
    [42] = "connect",     [43] = "accept",     [44] = "sendto",       [45] = "recvfrom",
    [49] = "bind",        [50] = "listen",     [56] = "clone",        [57] = "fork",
    [59] = "execve",      [60] = "exit",       [62] = "kill",         [78] = "getdents",
    [82] = "rename",      [84] = "rmdir",      [87] = "unlink",       [101] = "ptrace",
    [102] = "getuid",     [105] = "setuid",    [157] = "prctl",       [165] = "mount",
    [175] = "init_module", [176] = "delete_module", [217] = "getdents64", [257] = "openat",
    [263] = "unlinkat",   [313] = "finit_module", [321] = "bpf",      [322] = "execveat",
};

const char *syscall_name_x86_64(uint32_t nr)
{
    if (nr < sizeof NAMES / sizeof NAMES[0] && NAMES[nr])
        return NAMES[nr];
    return NULL;
}

static void fmt_syscall(char *buf, size_t cap, uint32_t nr)
{
    const char *n = syscall_name_x86_64(nr);
    if (n)
        snprintf(buf, cap, "%s (nr %" PRIu32 ")", n, nr);
    else
        snprintf(buf, cap, "syscall %" PRIu32, nr);
}

static int in_text(const kprofile_t *p, uint64_t a)
{
    return a >= p->stext && a < p->etext;
}

static int32_t rd32(const uint8_t *b)
{
    return (int32_t)((uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 |
                     (uint32_t)b[3] << 24);
}

static uint64_t rd64(const uint8_t *b)
{
    uint64_t v = 0;
    for (int i = 7; i >= 0; i--)
        v = (v << 8) | b[i];
    return v;
}

typedef enum { DIVERT_NONE, DIVERT_JMP, DIVERT_CALL } divert_t;

/* Decode the handler prologue; if it transfers control, store the target. */
static divert_t decode_prologue(const memsrc_t *m, uint64_t fn, uint64_t *target)
{
    uint8_t b[16];
    if (mem_read(m, fn, b, sizeof b) != 0)
        return DIVERT_NONE;
    size_t i = 0;
    uint64_t ip = fn;
    if (b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e && b[3] == 0xfa) /* endbr64 (IBT) */
        i = 4;
    ip += i;
    if (b[i] == 0xe9) { /* jmp rel32 */
        *target = ip + 5 + (int64_t)rd32(&b[i + 1]);
        return DIVERT_JMP;
    }
    if (b[i] == 0xe8) { /* call rel32 */
        *target = ip + 5 + (int64_t)rd32(&b[i + 1]);
        return DIVERT_CALL;
    }
    if (b[i] == 0xff && b[i + 1] == 0x25) { /* jmp qword [rip+disp32] */
        uint64_t slot = ip + 6 + (int64_t)rd32(&b[i + 2]);
        if (mem_read_u64(m, slot, target) != 0)
            *target = slot; /* unreadable slot: report the slot itself */
        return DIVERT_JMP;
    }
    if (i + 12 <= sizeof b && b[i] == 0x48 && b[i + 1] == 0xb8 && b[i + 10] == 0xff &&
        b[i + 11] == 0xe0) { /* movabs rax, imm64; jmp rax */
        *target = rd64(&b[i + 2]);
        return DIVERT_JMP;
    }
    return DIVERT_NONE;
}

typedef struct {
    uint32_t count;
    int64_t *off; /* entry - _stext */
} baseline_t;

static int baseline_load(const char *path, baseline_t *bl, char *err, size_t errlen)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        snprintf(err, errlen, "cannot open baseline %s: %s", path, strerror(errno));
        return -1;
    }
    char line[256];
    bl->count = 0;
    bl->off = NULL;
    uint32_t seen = 0;
    while (fgets(line, sizeof line, f)) {
        if (line[0] == '#' || line[0] == '\n')
            continue;
        unsigned long n;
        long long off;
        if (!bl->off) {
            if (sscanf(line, "syscall_count = %lu", &n) != 1 || n == 0 || n > 4096)
                goto bad;
            bl->count = (uint32_t)n;
            bl->off = calloc(n, sizeof *bl->off);
            if (!bl->off)
                goto bad;
            continue;
        }
        if (sscanf(line, "%lu %lli", &n, &off) != 2 || n >= bl->count)
            goto bad;
        bl->off[n] = off;
        seen++;
    }
    fclose(f);
    if (!bl->off || seen != bl->count) {
        snprintf(err, errlen, "baseline %s is incomplete", path);
        free(bl->off);
        bl->off = NULL;
        return -1;
    }
    return 0;
bad:
    fclose(f);
    free(bl->off);
    bl->off = NULL;
    snprintf(err, errlen, "baseline %.150s: malformed line: %.60s", path, line);
    return -1;
}

int baseline_save(const char *path, const memsrc_t *m, const kview_t *kv, char *err, size_t errlen)
{
    const kprofile_t *p = &kv->p;
    FILE *f = fopen(path, "w");
    if (!f) {
        snprintf(err, errlen, "cannot write %s: %s", path, strerror(errno));
        return -1;
    }
    fprintf(f, "# vmi-monitor syscall baseline v1: entry offsets relative to _stext\n");
    fprintf(f, "syscall_count = %" PRIu32 "\n", p->syscall_count);
    for (uint32_t i = 0; i < p->syscall_count; i++) {
        uint64_t e;
        if (mem_read_u64(m, p->sys_call_table + 8ull * i, &e) != 0) {
            fclose(f);
            remove(path);
            snprintf(err, errlen, "cannot read sys_call_table[%" PRIu32 "]", i);
            return -1;
        }
        fprintf(f, "%" PRIu32 " %" PRId64 "\n", i, (int64_t)(e - p->stext));
    }
    if (fclose(f) != 0) {
        snprintf(err, errlen, "error writing %s", path);
        return -1;
    }
    return 0;
}

int scan_syscalls(const memsrc_t *m, const kview_t *kv, const scan_opts_t *o, report_t *r)
{
    const kprofile_t *p = &kv->p;
    baseline_t bl = {0};
    char err[256];
    if (o->baseline) {
        if (baseline_load(o->baseline, &bl, err, sizeof err) != 0) {
            report_add(r, SEV_INFO, "baseline_error", -1, 0, "Baseline not used", "%s", err);
        } else if (bl.count != p->syscall_count) {
            report_add(r, SEV_INFO, "baseline_error", -1, 0, "Baseline not used",
                       "Baseline has %" PRIu32 " entries, profile has %" PRIu32 ".", bl.count,
                       p->syscall_count);
            free(bl.off);
            bl.off = NULL;
        }
    }

    uint32_t unreadable = 0;
    char name[48];
    for (uint32_t i = 0; i < p->syscall_count; i++) {
        uint64_t slot = p->sys_call_table + 8ull * i, fn;
        if (mem_read_u64(m, slot, &fn) != 0) {
            unreadable++;
            continue;
        }
        r->syscalls_checked++;
        fmt_syscall(name, sizeof name, i);

        if (!in_text(p, fn)) {
            report_add(r, SEV_HIGH, "syscall_table_hook", -1, fn,
                       "System call table entry points outside kernel text",
                       "%s -> 0x%" PRIx64 ", outside kernel text [0x%" PRIx64 ", 0x%" PRIx64 "). "
                       "Module rootkits overwrite sys_call_table entries like this to filter "
                       "what syscalls return.", name, fn, p->stext, p->etext);
            continue; /* the handler is foreign code; prologue checks add nothing */
        }

        if (bl.off && (int64_t)(fn - p->stext) != bl.off[i]) {
            report_add(r, SEV_HIGH, "syscall_table_changed", -1, fn,
                       "System call table entry differs from baseline",
                       "%s -> _stext+0x%" PRIx64 ", baseline _stext+0x%" PRIx64 ".", name,
                       fn - p->stext, (uint64_t)bl.off[i]);
        }

        uint64_t target = 0;
        divert_t d = decode_prologue(m, fn, &target);
        if (d == DIVERT_JMP && !in_text(p, target)) {
            report_add(r, SEV_HIGH, "inline_hook", -1, fn,
                       "Syscall handler jumps out of kernel text",
                       "The first instruction of %s at 0x%" PRIx64 " jumps to 0x%" PRIx64 ", "
                       "outside kernel text. That is the shape of an inline (trampoline) hook.",
                       name, fn, target);
        } else if (d == DIVERT_CALL && !in_text(p, target)) {
            report_add(r, SEV_MEDIUM, "ftrace_redirect", -1, fn,
                       "Syscall handler calls out of kernel text",
                       "%s at 0x%" PRIx64 " starts with a call to 0x%" PRIx64 ", outside kernel "
                       "text, consistent with an ftrace trampoline. Tracers (perf, bpftrace, "
                       "livepatch) do this legitimately; ftrace-based rootkits do too.",
                       name, fn, target);
        }
    }
    free(bl.off);

    if (unreadable) {
        report_add(r, SEV_MEDIUM, "syscall_table_unreadable", -1, p->sys_call_table,
                   "Part of the system call table could not be read",
                   "%" PRIu32 " of %" PRIu32 " entries were unreadable.", unreadable,
                   p->syscall_count);
    }
    return 0;
}

void scan_opts_default(scan_opts_t *o)
{
    memset(o, 0, sizeof *o);
    o->check_syscalls = o->check_processes = o->check_exe = 1;
    o->max_tasks = SCAN_DEFAULT_MAX_TASKS;
}

void kview_init(kview_t *kv, const kprofile_t *p, int64_t slide)
{
    kv->p = *p;
    kv->slide = slide;
    uint64_t s = (uint64_t)slide;
    kv->p.init_task += s;
    kv->p.sys_call_table += s;
    kv->p.stext += s;
    kv->p.etext += s;
    if (kv->p.have_entry_syscall)
        kv->p.entry_syscall_64 += s;
}

#define KASLR_ALIGN 0x200000ull        /* CONFIG_PHYSICAL_ALIGN minimum on x86_64 */
#define KASLR_MAX_SLIDE 0x40000000ull  /* 1 GiB kernel image window */

int kaslr_slide_from_lstar(const kprofile_t *p, uint64_t lstar, int64_t *slide, char *err,
                           size_t errlen)
{
    if (!p->have_entry_syscall) {
        snprintf(err, errlen, "profile has no symbol.entry_SYSCALL_64; pass --kaslr-slide");
        return -1;
    }
    int64_t s = (int64_t)(lstar - p->entry_syscall_64);
    uint64_t mag = s < 0 ? (uint64_t)-s : (uint64_t)s;
    if (mag % KASLR_ALIGN != 0 || mag >= KASLR_MAX_SLIDE) {
        snprintf(err, errlen,
                 "LSTAR 0x%" PRIx64 " gives slide %s0x%" PRIx64 ", which is not a plausible "
                 "KASLR offset (profile may not match the guest kernel)",
                 lstar, s < 0 ? "-" : "", mag);
        return -1;
    }
    *slide = s;
    return 0;
}

int scan_sanity_check(const memsrc_t *m, const kview_t *kv, char *err, size_t errlen)
{
    const kprofile_t *p = &kv->p;
    uint32_t pid;
    char comm[16];
    if (mem_read_u32(m, p->init_task + p->task_pid, &pid) != 0 ||
        mem_read(m, p->init_task + p->task_comm, comm, sizeof comm) != 0) {
        snprintf(err, errlen, "cannot read init_task at 0x%" PRIx64 " (wrong System.map or "
                 "KASLR slide?)", p->init_task);
        return -1;
    }
    comm[15] = '\0';
    if (pid != 0 || strncmp(comm, "swapper", 7) != 0) {
        snprintf(err, errlen, "init_task at 0x%" PRIx64 " has pid %" PRIu32 " and comm '%.15s', "
                 "expected pid 0 'swapper': the profile does not match this guest kernel",
                 p->init_task, pid, comm);
        return -1;
    }
    return 0;
}

int scan_run(const memsrc_t *m, const kview_t *kv, const scan_opts_t *o, report_t *r, char *err,
             size_t errlen)
{
    if (scan_sanity_check(m, kv, err, errlen) != 0)
        return -1;
    r->kaslr_slide = kv->slide;
    if (o->check_processes && scan_processes(m, kv, o, r) != 0) {
        snprintf(err, errlen, "out of memory during process scan");
        return -1;
    }
    if (o->check_syscalls)
        scan_syscalls(m, kv, o, r);
    return 0;
}
