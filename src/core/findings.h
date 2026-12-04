#ifndef VMIMON_FINDINGS_H
#define VMIMON_FINDINGS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef enum { SEV_INFO = 0, SEV_LOW, SEV_MEDIUM, SEV_HIGH } severity_t;

typedef struct {
    severity_t severity;
    char check[32];    /* stable machine id, e.g. "syscall_table_hook" */
    char title[96];
    char detail[256];
    int32_t pid;       /* -1 when not about a process */
    uint64_t address;  /* 0 when not about an address */
} finding_t;

typedef struct {
    int32_t pid;
    int32_t tgid;
    char comm[16];
    char exe[64];      /* basename of mm->exe_file, "" if unknown or kernel thread */
    uint64_t task;     /* task_struct address */
    int kernel_thread; /* mm == NULL */
    int in_task_list;  /* seen walking init_task.tasks */
    int in_proc_tree;  /* seen walking children/sibling from init_task */
} proc_entry_t;

typedef struct {
    finding_t *items;
    size_t n, cap;
    proc_entry_t *procs;
    size_t nprocs, procs_cap;
    size_t *proc_index; /* open-addressing hash: task -> procs[] slot + 1 */
    size_t index_cap;
    /* Scan metadata */
    int64_t kaslr_slide;
    uint32_t syscalls_checked;
    int truncated; /* a walk hit its safety limit */
} report_t;

void report_init(report_t *r);
void report_free(report_t *r);
void report_clear(report_t *r);

int report_add(report_t *r, severity_t sev, const char *check, int32_t pid, uint64_t addr,
               const char *title, const char *fmt, ...)
    __attribute__((format(printf, 7, 8)));

proc_entry_t *report_proc(report_t *r, uint64_t task); /* find or add */

const char *severity_name(severity_t s);
int severity_parse(const char *s, severity_t *out);
severity_t report_max_severity(const report_t *r);
size_t report_count_at_least(const report_t *r, severity_t s);

void report_print_text(FILE *out, const report_t *r, const char *target, int verbose);
void report_print_json(FILE *out, const report_t *r, const char *target, const char *backend);

#endif
