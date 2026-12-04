#include "profile.h"

#include <ctype.h>
#include <errno.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *key;
    size_t off;
    int is_u32;
} field_t;

#define F64(k, m) {k, offsetof(kprofile_t, m), 0}
static const field_t FIELDS[] = {
    F64("symbol.init_task", init_task),
    F64("symbol.sys_call_table", sys_call_table),
    F64("symbol._stext", stext),
    F64("symbol._etext", etext),
    F64("symbol.entry_SYSCALL_64", entry_syscall_64),
    F64("task_struct.tasks", task_tasks),
    F64("task_struct.pid", task_pid),
    F64("task_struct.tgid", task_tgid),
    F64("task_struct.comm", task_comm),
    F64("task_struct.mm", task_mm),
    F64("task_struct.children", task_children),
    F64("task_struct.sibling", task_sibling),
    F64("mm_struct.exe_file", mm_exe_file),
    F64("file.f_path.dentry", file_f_path_dentry),
    F64("dentry.d_name.name", dentry_d_name_name),
    {"syscall_count", offsetof(kprofile_t, syscall_count), 1},
};
#define NFIELDS (sizeof FIELDS / sizeof FIELDS[0])

static char *trim(char *s)
{
    while (isspace((unsigned char)*s))
        s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1]))
        *--e = '\0';
    return s;
}

static int parse_u64(const char *s, uint64_t *out)
{
    if (*s == '\0' || *s == '-')
        return -1;
    char *end;
    errno = 0;
    unsigned long long v = strtoull(s, &end, 0);
    if (errno || *end != '\0')
        return -1;
    *out = v;
    return 0;
}

static void set_flags(kprofile_t *p, unsigned seen_mask_exe, unsigned seen_entry)
{
    p->have_exe_path = seen_mask_exe == 7u;
    p->have_entry_syscall = seen_entry != 0;
}

int profile_load(const char *path, kprofile_t *p, char *err, size_t errlen)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        if (err)
            snprintf(err, errlen, "cannot open profile %s: %s", path, strerror(errno));
        return -1;
    }
    memset(p, 0, sizeof *p);
    char line[512];
    int lineno = 0;
    unsigned exe_mask = 0, entry = 0;
    while (fgets(line, sizeof line, f)) {
        lineno++;
        char *hash = strchr(line, '#');
        if (hash)
            *hash = '\0';
        char *s = trim(line);
        if (*s == '\0')
            continue;
        char *eq = strchr(s, '=');
        if (!eq) {
            if (err)
                snprintf(err, errlen, "%s:%d: expected key = value", path, lineno);
            fclose(f);
            return -1;
        }
        *eq = '\0';
        char *key = trim(s), *val = trim(eq + 1);
        size_t i = 0;
        for (; i < NFIELDS; i++)
            if (strcmp(FIELDS[i].key, key) == 0)
                break;
        uint64_t v;
        if (i == NFIELDS) {
            if (err)
                snprintf(err, errlen, "%s:%d: unknown key '%s'", path, lineno, key);
            fclose(f);
            return -1;
        }
        if (parse_u64(val, &v) != 0 || (FIELDS[i].is_u32 && v > UINT32_MAX)) {
            if (err)
                snprintf(err, errlen, "%s:%d: bad value '%s' for %s", path, lineno, val, key);
            fclose(f);
            return -1;
        }
        if (FIELDS[i].is_u32)
            *(uint32_t *)((char *)p + FIELDS[i].off) = (uint32_t)v;
        else
            *(uint64_t *)((char *)p + FIELDS[i].off) = v;
        if (strcmp(key, "mm_struct.exe_file") == 0)
            exe_mask |= 1;
        else if (strcmp(key, "file.f_path.dentry") == 0)
            exe_mask |= 2;
        else if (strcmp(key, "dentry.d_name.name") == 0)
            exe_mask |= 4;
        else if (strcmp(key, "symbol.entry_SYSCALL_64") == 0)
            entry = 1;
    }
    fclose(f);
    set_flags(p, exe_mask, entry);
    return 0;
}

int profile_load_system_map(const char *path, kprofile_t *p, char *err, size_t errlen)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        if (err)
            snprintf(err, errlen, "cannot open System.map %s: %s", path, strerror(errno));
        return -1;
    }
    char line[512], name[256], type;
    unsigned long long addr;
    int found = 0;
    while (fgets(line, sizeof line, f)) {
        if (sscanf(line, "%llx %c %255s", &addr, &type, name) != 3)
            continue;
        if (strcmp(name, "init_task") == 0)
            p->init_task = addr, found++;
        else if (strcmp(name, "sys_call_table") == 0)
            p->sys_call_table = addr, found++;
        else if (strcmp(name, "_stext") == 0)
            p->stext = addr, found++;
        else if (strcmp(name, "_etext") == 0)
            p->etext = addr, found++;
        else if (strcmp(name, "entry_SYSCALL_64") == 0)
            p->entry_syscall_64 = addr, p->have_entry_syscall = 1;
    }
    fclose(f);
    if (found < 4) {
        if (err)
            snprintf(err, errlen, "%s: found %d of 4 required symbols "
                     "(init_task, sys_call_table, _stext, _etext)", path, found);
        return -1;
    }
    return 0;
}

int profile_validate(const kprofile_t *p, char *err, size_t errlen)
{
    const char *missing = NULL;
    if (!p->init_task)
        missing = "symbol.init_task";
    else if (!p->sys_call_table)
        missing = "symbol.sys_call_table";
    else if (!p->stext)
        missing = "symbol._stext";
    else if (!p->etext)
        missing = "symbol._etext";
    else if (!p->task_tasks)
        missing = "task_struct.tasks";
    else if (!p->task_pid)
        missing = "task_struct.pid";
    else if (!p->task_comm)
        missing = "task_struct.comm";
    else if (!p->task_children)
        missing = "task_struct.children";
    else if (!p->task_sibling)
        missing = "task_struct.sibling";
    else if (!p->syscall_count)
        missing = "syscall_count";
    if (missing) {
        if (err)
            snprintf(err, errlen, "profile is missing %s", missing);
        return -1;
    }
    if (p->etext <= p->stext) {
        if (err)
            snprintf(err, errlen, "profile: _etext must be above _stext");
        return -1;
    }
    if (p->syscall_count > 4096) {
        if (err)
            snprintf(err, errlen, "profile: syscall_count %u is implausible", p->syscall_count);
        return -1;
    }
    return 0;
}

void profile_write(FILE *out, const kprofile_t *p)
{
    for (size_t i = 0; i < NFIELDS; i++) {
        if (FIELDS[i].is_u32) {
            fprintf(out, "%s = %" PRIu32 "\n", FIELDS[i].key,
                    *(const uint32_t *)((const char *)p + FIELDS[i].off));
        } else {
            uint64_t v = *(const uint64_t *)((const char *)p + FIELDS[i].off);
            if (v)
                fprintf(out, "%s = 0x%" PRIx64 "\n", FIELDS[i].key, v);
        }
    }
}
