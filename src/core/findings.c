#include "findings.h"

#include <inttypes.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef VMIMON_VERSION
#define VMIMON_VERSION "dev"
#endif

void report_init(report_t *r)
{
    memset(r, 0, sizeof *r);
}

void report_free(report_t *r)
{
    free(r->items);
    free(r->procs);
    free(r->proc_index);
    memset(r, 0, sizeof *r);
}

void report_clear(report_t *r)
{
    r->n = 0;
    r->nprocs = 0;
    if (r->proc_index)
        memset(r->proc_index, 0, r->index_cap * sizeof *r->proc_index);
    r->kaslr_slide = 0;
    r->syscalls_checked = 0;
    r->truncated = 0;
}

static void copy_str(char *dst, size_t cap, const char *src)
{
    snprintf(dst, cap, "%s", src ? src : "");
}

int report_add(report_t *r, severity_t sev, const char *check, int32_t pid, uint64_t addr,
               const char *title, const char *fmt, ...)
{
    if (r->n == r->cap) {
        size_t nc = r->cap ? r->cap * 2 : 16;
        finding_t *ni = realloc(r->items, nc * sizeof *ni);
        if (!ni)
            return -1;
        r->items = ni;
        r->cap = nc;
    }
    finding_t *f = &r->items[r->n++];
    memset(f, 0, sizeof *f);
    f->severity = sev;
    f->pid = pid;
    f->address = addr;
    copy_str(f->check, sizeof f->check, check);
    copy_str(f->title, sizeof f->title, title);
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(f->detail, sizeof f->detail, fmt, ap);
    va_end(ap);
    return 0;
}

static size_t hash_task(uint64_t task, size_t cap)
{
    task ^= task >> 33;
    task *= 0xff51afd7ed558ccdULL;
    task ^= task >> 33;
    return (size_t)(task & (cap - 1));
}

static int index_rebuild(report_t *r, size_t cap)
{
    size_t *ni = calloc(cap, sizeof *ni);
    if (!ni)
        return -1;
    for (size_t i = 0; i < r->nprocs; i++) {
        size_t h = hash_task(r->procs[i].task, cap);
        while (ni[h])
            h = (h + 1) & (cap - 1);
        ni[h] = i + 1;
    }
    free(r->proc_index);
    r->proc_index = ni;
    r->index_cap = cap;
    return 0;
}

proc_entry_t *report_proc(report_t *r, uint64_t task)
{
    if (!r->proc_index && index_rebuild(r, 128) != 0)
        return NULL;
    size_t h = hash_task(task, r->index_cap);
    while (r->proc_index[h]) {
        proc_entry_t *p = &r->procs[r->proc_index[h] - 1];
        if (p->task == task)
            return p;
        h = (h + 1) & (r->index_cap - 1);
    }
    if (r->nprocs == r->procs_cap) {
        size_t nc = r->procs_cap ? r->procs_cap * 2 : 64;
        proc_entry_t *np = realloc(r->procs, nc * sizeof *np);
        if (!np)
            return NULL;
        r->procs = np;
        r->procs_cap = nc;
    }
    size_t slot = r->nprocs++;
    proc_entry_t *p = &r->procs[slot];
    memset(p, 0, sizeof *p);
    p->task = task;
    p->pid = -1;
    p->tgid = -1;
    if ((r->nprocs * 2) > r->index_cap) {
        if (index_rebuild(r, r->index_cap * 2) != 0) {
            r->nprocs--;
            return NULL;
        }
    } else {
        r->proc_index[h] = slot + 1;
    }
    return p;
}

static const char *SEV_NAMES[] = {"info", "low", "medium", "high"};

const char *severity_name(severity_t s)
{
    return (unsigned)s < 4 ? SEV_NAMES[s] : "unknown";
}

int severity_parse(const char *s, severity_t *out)
{
    for (int i = 0; i < 4; i++)
        if (strcmp(s, SEV_NAMES[i]) == 0) {
            *out = (severity_t)i;
            return 0;
        }
    return -1;
}

severity_t report_max_severity(const report_t *r)
{
    severity_t m = SEV_INFO;
    for (size_t i = 0; i < r->n; i++)
        if (r->items[i].severity > m)
            m = r->items[i].severity;
    return m;
}

size_t report_count_at_least(const report_t *r, severity_t s)
{
    size_t c = 0;
    for (size_t i = 0; i < r->n; i++)
        c += r->items[i].severity >= s;
    return c;
}

static int cmp_proc(const void *a, const void *b)
{
    const proc_entry_t *x = a, *y = b;
    return (x->pid > y->pid) - (x->pid < y->pid);
}

void report_print_text(FILE *out, const report_t *r, const char *target, int verbose)
{
    fprintf(out, "vmi-monitor %s  target: %s\n", VMIMON_VERSION, target);
    fprintf(out, "KASLR slide: 0x%" PRIx64 "  processes: %zu  syscalls checked: %" PRIu32 "\n",
            (uint64_t)r->kaslr_slide, r->nprocs, r->syscalls_checked);
    if (r->truncated)
        fprintf(out, "warning: a list walk hit its safety limit; results may be incomplete\n");

    if (verbose && r->nprocs) {
        proc_entry_t *sorted = malloc(r->nprocs * sizeof *sorted);
        if (sorted) {
            memcpy(sorted, r->procs, r->nprocs * sizeof *sorted);
            qsort(sorted, r->nprocs, sizeof *sorted, cmp_proc);
            fprintf(out, "\n%-7s %-7s %-16s %-16s %-4s %-4s %s\n", "PID", "TGID", "COMM", "EXE",
                    "LIST", "TREE", "TASK");
            for (size_t i = 0; i < r->nprocs; i++) {
                const proc_entry_t *p = &sorted[i];
                fprintf(out, "%-7" PRId32 " %-7" PRId32 " %-16s %-16s %-4s %-4s 0x%016" PRIx64 "\n",
                        p->pid, p->tgid, p->comm, p->kernel_thread ? "[kernel]" : p->exe,
                        p->in_task_list ? "yes" : "NO", p->in_proc_tree ? "yes" : "NO", p->task);
            }
            free(sorted);
        }
    }

    fprintf(out, "\n");
    if (r->n == 0) {
        fprintf(out, "No findings.\n");
        return;
    }
    fprintf(out, "%zu finding(s):\n", r->n);
    for (int s = SEV_HIGH; s >= SEV_INFO; s--) {
        for (size_t i = 0; i < r->n; i++) {
            const finding_t *f = &r->items[i];
            if ((int)f->severity != s)
                continue;
            fprintf(out, "  [%-6s] %-22s %s\n", severity_name(f->severity), f->check, f->title);
            fprintf(out, "           %s\n", f->detail);
        }
    }
}

static void json_str(FILE *out, const char *s)
{
    fputc('"', out);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
        case '"': fputs("\\\"", out); break;
        case '\\': fputs("\\\\", out); break;
        case '\n': fputs("\\n", out); break;
        case '\r': fputs("\\r", out); break;
        case '\t': fputs("\\t", out); break;
        default:
            if (*p < 0x20 || *p >= 0x7f)
                fprintf(out, "\\u%04x", *p); /* guest bytes are untrusted: keep output ASCII */
            else
                fputc(*p, out);
        }
    }
    fputc('"', out);
}

void report_print_json(FILE *out, const report_t *r, const char *target, const char *backend)
{
    char ts[32];
    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(ts, sizeof ts, "%Y-%m-%dT%H:%M:%SZ", &tm);

    fprintf(out, "{\"schema\":1,\"tool\":\"vmi-monitor\",\"version\":");
    json_str(out, VMIMON_VERSION);
    fprintf(out, ",\"timestamp\":\"%s\",\"target\":", ts);
    json_str(out, target);
    fprintf(out, ",\"backend\":");
    json_str(out, backend);
    fprintf(out, ",\"kaslr_slide\":\"0x%" PRIx64 "\",\"syscalls_checked\":%" PRIu32
                 ",\"truncated\":%s,\"max_severity\":\"%s\",\"summary\":{",
            (uint64_t)r->kaslr_slide, r->syscalls_checked, r->truncated ? "true" : "false",
            r->n ? severity_name(report_max_severity(r)) : "none");
    for (int s = SEV_INFO; s <= SEV_HIGH; s++) {
        size_t c = 0;
        for (size_t i = 0; i < r->n; i++)
            c += (int)r->items[i].severity == s;
        fprintf(out, "%s\"%s\":%zu", s ? "," : "", severity_name((severity_t)s), c);
    }
    fprintf(out, "},\"findings\":[");
    for (size_t i = 0; i < r->n; i++) {
        const finding_t *f = &r->items[i];
        fprintf(out, "%s{\"severity\":\"%s\",\"check\":", i ? "," : "", severity_name(f->severity));
        json_str(out, f->check);
        fprintf(out, ",\"title\":");
        json_str(out, f->title);
        fprintf(out, ",\"detail\":");
        json_str(out, f->detail);
        if (f->pid >= 0)
            fprintf(out, ",\"pid\":%" PRId32, f->pid);
        if (f->address)
            fprintf(out, ",\"address\":\"0x%" PRIx64 "\"", f->address);
        fputc('}', out);
    }
    fprintf(out, "],\"processes\":[");
    proc_entry_t *sorted = r->nprocs ? malloc(r->nprocs * sizeof *sorted) : NULL;
    const proc_entry_t *list = r->procs;
    if (sorted) {
        memcpy(sorted, r->procs, r->nprocs * sizeof *sorted);
        qsort(sorted, r->nprocs, sizeof *sorted, cmp_proc);
        list = sorted;
    }
    for (size_t i = 0; i < r->nprocs; i++) {
        const proc_entry_t *p = &list[i];
        fprintf(out, "%s{\"pid\":%" PRId32 ",\"tgid\":%" PRId32 ",\"comm\":", i ? "," : "", p->pid,
                p->tgid);
        json_str(out, p->comm);
        fprintf(out, ",\"exe\":");
        json_str(out, p->exe);
        fprintf(out, ",\"kernel_thread\":%s,\"in_task_list\":%s,\"in_proc_tree\":%s,\"task\":\"0x%" PRIx64 "\"}",
                p->kernel_thread ? "true" : "false", p->in_task_list ? "true" : "false",
                p->in_proc_tree ? "true" : "false", p->task);
    }
    free(sorted);
    fprintf(out, "]}\n");
}
