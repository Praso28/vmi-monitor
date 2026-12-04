/*
 * Process cross-view: walk the guest's process list two independent ways and
 * compare.
 *
 *   view A: init_task.tasks, the list procfs, ps and top iterate
 *   view B: init_task.children -> each child's .sibling, recursively
 *
 * Both lists hold exactly the thread-group leaders (see copy_process() in
 * kernel/fork.c), so on a healthy kernel the two views agree. A rootkit that
 * hides a process by unlinking it from .tasks (DKOM) usually leaves it in its
 * parent's children list, which is what this pass catches.
 */
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#include "scan.h"

static const char *basename_of(const char *path)
{
    const char *s = strrchr(path, '/');
    return s ? s + 1 : path;
}

static int starts_with(const char *s, const char *prefix)
{
    return strncmp(s, prefix, strlen(prefix)) == 0;
}

/* Executables whose processes are normally named after the script they run. */
static int is_interpreter(const char *exe)
{
    static const char *const names[] = {"python", "perl", "ruby", "node", "bash", "sh",
                                        "dash", "zsh", "java", "php", "busybox", "env"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (starts_with(exe, names[i]))
            return 1;
    return 0;
}

/* Names the kernel gives its own threads. A user-space process using one of
 * these is a common way for miners and backdoors to blend into `ps`. */
static int looks_like_kthread_name(const char *comm)
{
    static const char *const prefixes[] = {"kworker", "ksoftirqd", "kthreadd", "migration/",
                                           "rcu_", "kswapd", "watchdog/", "cpuhp/", "khugepaged",
                                           "kcompactd", "jbd2/", "irq/"};
    if (comm[0] == '[')
        return 1;
    for (size_t i = 0; i < sizeof prefixes / sizeof prefixes[0]; i++)
        if (starts_with(comm, prefixes[i]))
            return 1;
    return 0;
}

static const proc_entry_t *sort_ctx;

static int cmp_by_pid(const void *a, const void *b)
{
    int32_t x = sort_ctx[*(const size_t *)a].pid, y = sort_ctx[*(const size_t *)b].pid;
    return (x > y) - (x < y);
}

static void read_task_details(const memsrc_t *m, const kprofile_t *p, proc_entry_t *e)
{
    uint32_t v;
    if (mem_read_u32(m, e->task + p->task_pid, &v) == 0)
        e->pid = (int32_t)v;
    if (p->task_tgid && mem_read_u32(m, e->task + p->task_tgid, &v) == 0)
        e->tgid = (int32_t)v;
    char comm[16];
    if (mem_read(m, e->task + p->task_comm, comm, sizeof comm) == 0) {
        comm[15] = '\0';
        memcpy(e->comm, comm, sizeof e->comm);
    } else {
        snprintf(e->comm, sizeof e->comm, "?");
    }

    if (!p->task_mm)
        return;
    uint64_t mm = 0;
    if (mem_read_u64(m, e->task + p->task_mm, &mm) != 0)
        return;
    e->kernel_thread = mm == 0;
    if (!mm || !p->have_exe_path)
        return;

    uint64_t file = 0, dentry = 0, name = 0;
    char path[256];
    if (mem_read_u64(m, mm + p->mm_exe_file, &file) != 0 || !file)
        return;
    if (mem_read_u64(m, file + p->file_f_path_dentry, &dentry) != 0 || !dentry)
        return;
    if (mem_read_u64(m, dentry + p->dentry_d_name_name, &name) != 0 || !name)
        return;
    if (mem_read_cstr(m, name, path, sizeof path) != 0)
        return;
    const char *base = basename_of(path);
    size_t n = strlen(base);
    if (n >= sizeof e->exe)
        n = sizeof e->exe - 1; /* intentional truncation */
    memcpy(e->exe, base, n);
    e->exe[n] = '\0';
}

/* View A: walk init_task.tasks. Returns 1 if the walk got back to the head. */
static int walk_task_list(const memsrc_t *m, const kprofile_t *p, const scan_opts_t *o,
                          report_t *r)
{
    const uint64_t head = p->init_task + p->task_tasks;
    uint64_t node = 0;
    uint32_t steps = 0;

    if (mem_read_u64(m, head, &node) != 0) {
        report_add(r, SEV_MEDIUM, "walk_error", -1, head, "Task list unreadable",
                   "Could not read init_task.tasks.next at 0x%" PRIx64 ".", head);
        return 0;
    }
    while (node != head) {
        if (++steps > o->max_tasks) {
            r->truncated = 1;
            report_add(r, SEV_MEDIUM, "walk_limit", -1, 0, "Task list walk stopped at limit",
                       "Walked %" PRIu32 " entries of init_task.tasks without returning to the "
                       "head. The list may be corrupted or looped.", o->max_tasks);
            return 0;
        }
        uint64_t next;
        if (mem_read_u64(m, node, &next) != 0) {
            report_add(r, SEV_MEDIUM, "walk_error", -1, node, "Task list walk broken",
                       "init_task.tasks leads to unreadable address 0x%" PRIx64 ".", node);
            return 0;
        }
        uint64_t task = node - p->task_tasks;
        proc_entry_t *e = report_proc(r, task);
        if (!e)
            return 0;
        if (e->in_task_list) {
            report_add(r, SEV_HIGH, "list_corruption", -1, task, "Task list contains a loop",
                       "init_task.tasks revisits task 0x%" PRIx64 " before returning to its "
                       "head. A broken list is a sign of tampering or a bad profile.", task);
            return 0;
        }
        e->in_task_list = 1;
        node = next;
    }
    return 1;
}

/* View B: breadth-first over children/sibling lists. Returns 1 if complete. */
static int walk_process_tree(const memsrc_t *m, const kprofile_t *p, const scan_opts_t *o,
                             report_t *r)
{
    size_t cap = 256, qh = 0, qt = 0;
    uint64_t *queue = malloc(cap * sizeof *queue);
    if (!queue)
        return 0;
    queue[qt++] = p->init_task;
    uint32_t steps = 0;
    int complete = 1;

    while (complete && qh < qt) {
        uint64_t parent = queue[qh++];
        uint64_t head = parent + p->task_children, node;
        if (mem_read_u64(m, head, &node) != 0) {
            report_add(r, SEV_MEDIUM, "walk_error", -1, parent, "Process tree walk broken",
                       "Could not read the children list of task 0x%" PRIx64 ".", parent);
            complete = 0;
            break;
        }
        while (node != head) {
            if (++steps > o->max_tasks) {
                r->truncated = 1;
                report_add(r, SEV_MEDIUM, "walk_limit", -1, 0, "Process tree walk stopped at limit",
                           "Visited %" PRIu32 " children/sibling links without finishing. The "
                           "tree may be corrupted or looped.", o->max_tasks);
                complete = 0;
                break;
            }
            uint64_t next;
            if (mem_read_u64(m, node, &next) != 0) {
                report_add(r, SEV_MEDIUM, "walk_error", -1, node, "Process tree walk broken",
                           "A children/sibling list leads to unreadable address 0x%" PRIx64 ".",
                           node);
                complete = 0;
                break;
            }
            uint64_t child = node - p->task_sibling;
            proc_entry_t *e = report_proc(r, child);
            if (!e) {
                complete = 0;
                break;
            }
            if (e->in_proc_tree) {
                report_add(r, SEV_HIGH, "list_corruption", -1, child,
                           "Process tree contains a loop",
                           "Task 0x%" PRIx64 " is reached twice through children/sibling "
                           "links.", child);
                complete = 0;
                break;
            }
            e->in_proc_tree = 1;
            if (qt == cap) {
                uint64_t *nq = realloc(queue, cap * 2 * sizeof *nq);
                if (!nq) {
                    complete = 0;
                    break;
                }
                queue = nq;
                cap *= 2;
            }
            queue[qt++] = child;
            node = next;
        }
    }
    free(queue);
    return complete;
}

int scan_processes(const memsrc_t *m, const kview_t *kv, const scan_opts_t *o, report_t *r)
{
    const kprofile_t *p = &kv->p;

    proc_entry_t *init = report_proc(r, p->init_task);
    if (!init)
        return -1;
    init->in_task_list = init->in_proc_tree = 1;

    int list_ok = walk_task_list(m, p, o, r);
    int tree_ok = walk_process_tree(m, p, o, r);

    for (size_t i = 0; i < r->nprocs; i++)
        read_task_details(m, p, &r->procs[i]);

    if (!list_ok || !tree_ok) {
        report_add(r, SEV_INFO, "cross_view_skipped", -1, 0, "Hidden-process check skipped",
                   "The %s walk did not complete, so comparing the two views would report "
                   "false positives. See the walk finding above.",
                   !list_ok ? "task list" : "process tree");
    }
    for (size_t i = 0; list_ok && tree_ok && i < r->nprocs; i++) {
        proc_entry_t *e = &r->procs[i];
        if (e->in_proc_tree && !e->in_task_list) {
            report_add(r, SEV_HIGH, "hidden_process", e->pid, e->task,
                       "Process hidden from the task list",
                       "PID %" PRId32 " (%s) is in its parent's children list but not in "
                       "init_task.tasks, so ps and /proc will not show it. Unlinking a task "
                       "this way is a common DKOM hiding technique.", e->pid, e->comm);
        } else if (e->in_task_list && !e->in_proc_tree) {
            report_add(r, SEV_MEDIUM, "orphan_task", e->pid, e->task,
                       "Task missing from the process tree",
                       "PID %" PRId32 " (%s) is in init_task.tasks but in no parent's children "
                       "list. On a paused guest this should not happen.", e->pid, e->comm);
        }
    }

    /* Two thread-group leaders with the same PID cannot coexist. */
    size_t *order = malloc(r->nprocs * sizeof *order);
    if (order) {
        for (size_t i = 0; i < r->nprocs; i++)
            order[i] = i;
        sort_ctx = r->procs;
        qsort(order, r->nprocs, sizeof *order, cmp_by_pid);
        for (size_t k = 1; k < r->nprocs; k++) {
            const proc_entry_t *a = &r->procs[order[k - 1]], *b = &r->procs[order[k]];
            if (a->pid > 0 && a->pid == b->pid) {
                report_add(r, SEV_MEDIUM, "duplicate_pid", a->pid, b->task,
                           "Two processes share a PID",
                           "Tasks 0x%" PRIx64 " (%s) and 0x%" PRIx64 " (%s) both report PID %" PRId32 ".",
                           a->task, a->comm, b->task, b->comm, a->pid);
            }
        }
        free(order);
    }

    if (!o->check_exe)
        return 0;
    for (size_t i = 0; i < r->nprocs; i++) {
        proc_entry_t *e = &r->procs[i];
        if (e->kernel_thread || e->exe[0] == '\0')
            continue;
        if (looks_like_kthread_name(e->comm)) {
            report_add(r, SEV_MEDIUM, "kthread_impersonation", e->pid, e->task,
                       "User process named like a kernel thread",
                       "PID %" PRId32 " is a user-space process (it has an mm) running %s but "
                       "calls itself '%s'. Malware often borrows kernel thread names to blend "
                       "into ps output.", e->pid, e->exe, e->comm);
            continue;
        }
        /* comm holds at most 15 characters of the executable's name. */
        if (strncmp(e->comm, e->exe, 15) != 0 && !is_interpreter(e->exe)) {
            report_add(r, SEV_LOW, "comm_mismatch", e->pid, e->task,
                       "Process name differs from its executable",
                       "PID %" PRId32 " calls itself '%s' but runs %s. Programs may rename "
                       "themselves (prctl PR_SET_NAME), so treat this as a lead to review.",
                       e->pid, e->comm, e->exe);
        }
    }
    return 0;
}
