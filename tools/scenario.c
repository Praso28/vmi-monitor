#include "scenario.h"

#include <string.h>

const scenario_info_t SCENARIOS[] = {
    {"clean", "A healthy guest: 14 processes, intact system call table."},
    {"syscall-table-hook",
     "getdents64 and kill in sys_call_table point into module memory, the way a loadable "
     "kernel module rootkit hides files and takes commands."},
    {"inline-hook",
     "The openat handler is patched to jump to code outside kernel text, and execve starts "
     "with a call to an ftrace-style trampoline."},
    {"hidden-process",
     "One process is unlinked from init_task.tasks (invisible to ps) but is still in its "
     "parent's children list."},
    {"masquerade",
     "A user process calls itself kworker/1:2, and another calls itself sshd while running "
     "a different binary."},
    {"rootkit",
     "Combined: hooked getdents64 and kill plus a hidden process, the usual footprint of an "
     "LKM rootkit."},
};
const size_t NUM_SCENARIOS = sizeof SCENARIOS / sizeof SCENARIOS[0];

/* Link-time layout of the synthetic kernel. */
#define STEXT 0xffffffff81000000ull
#define ETEXT 0xffffffff82002000ull
#define ENTRY_SYSCALL_64 0xffffffff82000040ull
#define SYS_CALL_TABLE 0xffffffff82400280ull
#define INIT_TASK 0xffffffff83013940ull
#define HANDLERS (STEXT + 0x100000ull)
#define NI_SYSCALL (STEXT + 0x0ff000ull)
#define FTRACE_CALLER (STEXT + 0x0fe000ull)
#define NR_SYSCALLS 462u

/* Runtime (not slid) addresses. */
#define HEAP 0xffff888100000000ull
#define MODULES 0xffffffffc0a00000ull

/* Synthetic structure offsets. */
#define O_TASKS 0x8b0ull
#define O_PID 0x9a8ull
#define O_TGID 0x9acull
#define O_COMM 0xbc8ull
#define O_MM 0x900ull
#define O_CHILDREN 0x9c8ull
#define O_SIBLING 0x9d8ull
#define O_MM_EXE 0x3a8ull
#define O_FILE_DENTRY 0x48ull
#define O_DENTRY_NAME 0x28ull

#define MAX_T 32

typedef struct {
    snapshot_t *s;
    uint64_t slide;
    uint64_t task[MAX_T];
    int parent[MAX_T];
    int hidden[MAX_T]; /* unlinked from tasks list */
    int n;
    uint64_t heap_next;
} builder_t;

static uint64_t halloc(builder_t *b, uint64_t size)
{
    uint64_t a = b->heap_next;
    b->heap_next += (size + 0xfffull) & ~0xfffull;
    return a;
}

static uint64_t slid(const builder_t *b, uint64_t a)
{
    return a + b->slide;
}

/* Add a process; exe == NULL makes a kernel thread. Returns its index. */
static int add_task(builder_t *b, int parent, uint32_t pid, const char *comm, const char *exe)
{
    int i = b->n++;
    uint64_t t = i == 0 ? slid(b, INIT_TASK) : halloc(b, 0x3000);
    b->task[i] = t;
    b->parent[i] = parent;
    b->hidden[i] = 0;
    snapshot_write_u32(b->s, t + O_PID, pid);
    snapshot_write_u32(b->s, t + O_TGID, pid);
    char c[16] = {0};
    strncpy(c, comm, 15);
    snapshot_write(b->s, t + O_COMM, c, sizeof c);
    uint64_t mm = 0;
    if (exe) {
        mm = halloc(b, 0x1000);
        uint64_t file = halloc(b, 0x1000), dentry = halloc(b, 0x1000), name = halloc(b, 0x1000);
        snapshot_write_u64(b->s, mm + O_MM_EXE, file);
        snapshot_write_u64(b->s, file + O_FILE_DENTRY, dentry);
        snapshot_write_u64(b->s, dentry + O_DENTRY_NAME, name);
        snapshot_write(b->s, name, exe, strlen(exe) + 1);
    }
    snapshot_write_u64(b->s, t + O_MM, mm);
    return i;
}

/* Write a circular list: head, then nodes[0..n-1]. */
static void link_list(snapshot_t *s, uint64_t head, const uint64_t *nodes, int n)
{
    uint64_t prev = head;
    for (int k = 0; k < n; k++) {
        snapshot_write_u64(s, prev, nodes[k]);     /* next */
        snapshot_write_u64(s, nodes[k] + 8, prev); /* prev */
        prev = nodes[k];
    }
    snapshot_write_u64(s, prev, head);
    snapshot_write_u64(s, head + 8, prev);
}

static void link_all(builder_t *b)
{
    uint64_t nodes[MAX_T] = {0};
    int n = 0;
    for (int i = 1; i < b->n; i++)
        if (!b->hidden[i])
            nodes[n++] = b->task[i] + O_TASKS;
    link_list(b->s, b->task[0] + O_TASKS, nodes, n);

    for (int p = 0; p < b->n; p++) {
        n = 0;
        for (int i = 1; i < b->n; i++)
            if (b->parent[i] == p)
                nodes[n++] = b->task[i] + O_SIBLING;
        link_list(b->s, b->task[p] + O_CHILDREN, nodes, n);
    }
    /* A hidden task's own tasks node points at itself, as list_del_init leaves it. */
    for (int i = 1; i < b->n; i++)
        if (b->hidden[i]) {
            snapshot_write_u64(b->s, b->task[i] + O_TASKS, b->task[i] + O_TASKS);
            snapshot_write_u64(b->s, b->task[i] + O_TASKS + 8, b->task[i] + O_TASKS);
        }
}

static void write_rel32_insn(builder_t *b, uint64_t at, uint8_t opcode, uint64_t target)
{
    uint8_t insn[9] = {0xf3, 0x0f, 0x1e, 0xfa, opcode}; /* endbr64; op rel32 */
    int32_t rel = (int32_t)(int64_t)(target - (at + 4 + 5));
    for (int i = 0; i < 4; i++)
        insn[5 + i] = (uint8_t)((uint32_t)rel >> (8 * i));
    snapshot_write(b->s, at, insn, sizeof insn);
}

static void build_kernel(builder_t *b)
{
    /* Handlers: endbr64; nopl 0x0(%rax,%rax,1) (the ftrace fentry pad); push %rbp */
    static const uint8_t prologue[] = {0xf3, 0x0f, 0x1e, 0xfa, 0x0f, 0x1f, 0x44, 0x00, 0x00, 0x55,
                                       0x48, 0x89, 0xe5, 0x90, 0x90, 0x90};
    snapshot_write(b->s, slid(b, NI_SYSCALL), prologue, sizeof prologue);
    snapshot_write(b->s, slid(b, FTRACE_CALLER), prologue, sizeof prologue);
    for (uint32_t i = 0; i < NR_SYSCALLS; i++) {
        /* x86_64 has no syscalls 336..423; those slots hold sys_ni_syscall. */
        uint64_t h = (i > 335 && i < 424) ? NI_SYSCALL : HANDLERS + 0x40ull * i;
        if (h != NI_SYSCALL)
            snapshot_write(b->s, slid(b, h), prologue, sizeof prologue);
        snapshot_write_u64(b->s, slid(b, SYS_CALL_TABLE) + 8ull * i, slid(b, h));
    }
    /* Entry point bytes so LSTAR resolves to mapped text. */
    snapshot_write(b->s, slid(b, ENTRY_SYSCALL_64), prologue, sizeof prologue);
}

static void build_processes(builder_t *b, int hide, int masquerade)
{
    add_task(b, -1, 0, "swapper/0", NULL);
    int systemd = add_task(b, 0, 1, "systemd", "systemd");
    int kthreadd = add_task(b, 0, 2, "kthreadd", NULL);
    add_task(b, kthreadd, 3, "rcu_gp", NULL);
    add_task(b, kthreadd, 14, "ksoftirqd/0", NULL);
    add_task(b, kthreadd, 87, "kworker/0:2", NULL);
    add_task(b, systemd, 312, "systemd-journal", "systemd-journald");
    add_task(b, systemd, 640, "cron", "cron");
    int sshd = add_task(b, systemd, 801, "sshd", "sshd");
    int sshd2 = add_task(b, sshd, 1201, "sshd", "sshd");
    add_task(b, sshd2, 1203, "bash", "bash");
    add_task(b, systemd, 902, "backup.py", "python3.11"); /* interpreter: not a mismatch */
    add_task(b, systemd, 1010, "nginx", "nginx");
    add_task(b, systemd, 1500, "chrome", "chrome");
    if (hide) {
        int h = add_task(b, systemd, 4242, "sysupdate", "sysupdate");
        b->hidden[h] = 1;
    }
    if (masquerade) {
        add_task(b, systemd, 2077, "kworker/1:2", "payload");
        add_task(b, sshd2, 2101, "sshd", "socat");
    }
    link_all(b);
}

static void hook_table(builder_t *b, uint32_t nr, uint64_t target)
{
    static const uint8_t code[] = {0x55, 0x48, 0x89, 0xe5, 0xc3};
    snapshot_write(b->s, target, code, sizeof code);
    snapshot_write_u64(b->s, slid(b, SYS_CALL_TABLE) + 8ull * nr, target);
}

int scenario_build(const char *name, snapshot_t *s, kprofile_t *prof)
{
    size_t idx = 0;
    while (idx < NUM_SCENARIOS && strcmp(SCENARIOS[idx].name, name) != 0)
        idx++;
    if (idx == NUM_SCENARIOS)
        return -1;

    builder_t b = {.s = s, .slide = (uint64_t)SCENARIO_KASLR_SLIDE, .heap_next = HEAP};
    memset(prof, 0, sizeof *prof);
    prof->init_task = INIT_TASK;
    prof->sys_call_table = SYS_CALL_TABLE;
    prof->stext = STEXT;
    prof->etext = ETEXT;
    prof->entry_syscall_64 = ENTRY_SYSCALL_64;
    prof->have_entry_syscall = 1;
    prof->task_tasks = O_TASKS;
    prof->task_pid = O_PID;
    prof->task_tgid = O_TGID;
    prof->task_comm = O_COMM;
    prof->task_mm = O_MM;
    prof->task_children = O_CHILDREN;
    prof->task_sibling = O_SIBLING;
    prof->mm_exe_file = O_MM_EXE;
    prof->file_f_path_dentry = O_FILE_DENTRY;
    prof->dentry_d_name_name = O_DENTRY_NAME;
    prof->have_exe_path = 1;
    prof->syscall_count = NR_SYSCALLS;
    s->lstar = slid(&b, ENTRY_SYSCALL_64);

    const int hide = !strcmp(name, "hidden-process") || !strcmp(name, "rootkit");
    build_kernel(&b);
    build_processes(&b, hide, !strcmp(name, "masquerade"));

    if (!strcmp(name, "syscall-table-hook") || !strcmp(name, "rootkit")) {
        hook_table(&b, 217, MODULES + 0x1120); /* getdents64 */
        hook_table(&b, 62, MODULES + 0x1480);  /* kill */
    }
    if (!strcmp(name, "inline-hook")) {
        write_rel32_insn(&b, slid(&b, HANDLERS + 0x40ull * 257), 0xe9, MODULES + 0x100000); /* openat: jmp */
        write_rel32_insn(&b, slid(&b, HANDLERS + 0x40ull * 59), 0xe8, MODULES + 0x200000);  /* execve: call */
    }
    return 0;
}
