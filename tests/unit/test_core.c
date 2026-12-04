/* Unit tests for the detection core, run against synthetic snapshots. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../../tools/scenario.h"
#include "core/scan.h"

static int g_failed, g_checks;

#define CHECK(cond)                                                                    \
    do {                                                                               \
        g_checks++;                                                                    \
        if (!(cond)) {                                                                 \
            g_failed++;                                                                \
            fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond);   \
        }                                                                              \
    } while (0)

static size_t count_check(const report_t *r, const char *check)
{
    size_t c = 0;
    for (size_t i = 0; i < r->n; i++)
        c += strcmp(r->items[i].check, check) == 0;
    return c;
}

static const finding_t *find_check(const report_t *r, const char *check)
{
    for (size_t i = 0; i < r->n; i++)
        if (strcmp(r->items[i].check, check) == 0)
            return &r->items[i];
    return NULL;
}

typedef struct {
    snapshot_t snap;
    kprofile_t prof;
    kview_t kv;
    memsrc_t mem;
    report_t r;
} fixture_t;

static void fx_setup(fixture_t *f, const char *scenario)
{
    snapshot_init(&f->snap);
    if (scenario_build(scenario, &f->snap, &f->prof) != 0) {
        fprintf(stderr, "no scenario %s\n", scenario);
        exit(2);
    }
    int64_t slide = 0;
    char err[256];
    if (kaslr_slide_from_lstar(&f->prof, f->snap.lstar, &slide, err, sizeof err) != 0) {
        fprintf(stderr, "%s\n", err);
        exit(2);
    }
    kview_init(&f->kv, &f->prof, slide);
    f->mem = snapshot_memsrc(&f->snap);
    report_init(&f->r);
}

static int fx_scan(fixture_t *f)
{
    scan_opts_t o;
    scan_opts_default(&o);
    char err[256];
    return scan_run(&f->mem, &f->kv, &o, &f->r, err, sizeof err);
}

static void fx_teardown(fixture_t *f)
{
    report_free(&f->r);
    snapshot_free(&f->snap);
}

/* ---------------------------------------------------------------------- */

static void test_mem_helpers(void)
{
    snapshot_t s;
    snapshot_init(&s);
    const uint64_t base = 0xffff888000000000ull;
    snapshot_write_u64(&s, base + 0xffc, 0x1122334455667788ull); /* spans two pages */
    memsrc_t m = snapshot_memsrc(&s);
    uint64_t v = 0;
    CHECK(mem_read_u64(&m, base + 0xffc, &v) == 0 && v == 0x1122334455667788ull);
    uint32_t w = 0;
    CHECK(mem_read_u32(&m, base + 0x1000, &w) == 0 && w == 0x11223344u);
    CHECK(mem_read_u64(&m, base + 0x2ffc, &v) == -1); /* unmapped */

    /* String running into an unmapped page stops cleanly. */
    snapshot_write(&s, base + 0x2ffd, "abc", 3);
    char buf[16];
    CHECK(mem_read_cstr(&m, base + 0x2ffd, buf, sizeof buf) == 0 && !strcmp(buf, "abc"));
    CHECK(mem_read_cstr(&m, base + 0x9000, buf, sizeof buf) == -1 && buf[0] == '\0');
    /* Truncation keeps the terminator. */
    snapshot_write(&s, base + 0x100, "0123456789abcdefXYZ", 20);
    CHECK(mem_read_cstr(&m, base + 0x100, buf, 8) == 0 && !strcmp(buf, "0123456"));
    snapshot_free(&s);
}

static void test_snapshot_roundtrip(void)
{
    snapshot_t s, t;
    kprofile_t p;
    snapshot_init(&s);
    CHECK(scenario_build("clean", &s, &p) == 0);
    char path[] = "/tmp/vmimon-test-XXXXXX";
    int fd = mkstemp(path);
    CHECK(fd >= 0);
    close(fd);
    CHECK(snapshot_save(&s, path) == 0);
    char err[256];
    CHECK(snapshot_load(&t, path, err, sizeof err) == 0);
    CHECK(t.n == s.n && t.lstar == s.lstar);
    CHECK(t.n > 0 && memcmp(t.pages, s.pages, s.n * sizeof *s.pages) == 0);
    snapshot_free(&t);

    /* Truncated file is rejected, not half-loaded. */
    CHECK(truncate(path, 24 + 4096) == 0);
    CHECK(snapshot_load(&t, path, err, sizeof err) == -1 && t.n == 0);
    /* Garbage is rejected. */
    FILE *f = fopen(path, "wb");
    fputs("not a snapshot at all, definitely", f);
    fclose(f);
    CHECK(snapshot_load(&t, path, err, sizeof err) == -1);
    unlink(path);
    snapshot_free(&s);
}

static void write_file(const char *path, const char *text)
{
    FILE *f = fopen(path, "w");
    fputs(text, f);
    fclose(f);
}

static void test_profile_parse(void)
{
    char path[] = "/tmp/vmimon-prof-XXXXXX";
    int fd = mkstemp(path);
    close(fd);
    kprofile_t p;
    char err[256];

    write_file(path, "# comment\n"
                     "symbol.init_task = 0xffffffff83013940\n"
                     "symbol.sys_call_table=0xffffffff82400280   # trailing\n"
                     "symbol._stext = 0xffffffff81000000\n"
                     "symbol._etext = 0xffffffff82002000\n"
                     "task_struct.tasks = 0x8b0\n task_struct.pid = 2472\n"
                     "task_struct.comm = 0xbc8\ntask_struct.children = 0x9c8\n"
                     "task_struct.sibling = 0x9d8\nsyscall_count = 462\n");
    CHECK(profile_load(path, &p, err, sizeof err) == 0);
    CHECK(p.task_pid == 2472 && p.syscall_count == 462 && p.sys_call_table == 0xffffffff82400280ull);
    CHECK(!p.have_exe_path && !p.have_entry_syscall);
    CHECK(profile_validate(&p, err, sizeof err) == 0);

    write_file(path, "task_struct.pidd = 1\n");
    CHECK(profile_load(path, &p, err, sizeof err) == -1 && strstr(err, "unknown key"));
    write_file(path, "task_struct.pid = 12abc\n");
    CHECK(profile_load(path, &p, err, sizeof err) == -1 && strstr(err, "bad value"));
    write_file(path, "task_struct.pid 12\n");
    CHECK(profile_load(path, &p, err, sizeof err) == -1);
    write_file(path, "syscall_count = 0x100000000\n");
    CHECK(profile_load(path, &p, err, sizeof err) == -1);
    write_file(path, "task_struct.pid = 0x10\n");
    CHECK(profile_load(path, &p, err, sizeof err) == 0);
    CHECK(profile_validate(&p, err, sizeof err) == -1 && strstr(err, "missing"));

    /* System.map overlay */
    write_file(path, "ffffffff81000000 T _stext\n"
                     "ffffffff82000040 T entry_SYSCALL_64\n"
                     "ffffffff82002000 T _etext\n"
                     "ffffffff82400280 D sys_call_table\n"
                     "ffffffff83013940 D init_task\n"
                     "garbage line\n");
    memset(&p, 0, sizeof p);
    CHECK(profile_load_system_map(path, &p, err, sizeof err) == 0);
    CHECK(p.init_task == 0xffffffff83013940ull && p.have_entry_syscall &&
          p.entry_syscall_64 == 0xffffffff82000040ull);
    write_file(path, "ffffffff81000000 T _stext\n");
    CHECK(profile_load_system_map(path, &p, err, sizeof err) == -1);
    unlink(path);
}

static void test_kaslr(void)
{
    kprofile_t p = {0};
    int64_t slide = 0;
    char err[256];
    CHECK(kaslr_slide_from_lstar(&p, 0xffffffff9e600040ull, &slide, err, sizeof err) == -1);
    p.entry_syscall_64 = 0xffffffff82000040ull;
    p.have_entry_syscall = 1;
    CHECK(kaslr_slide_from_lstar(&p, 0xffffffff9e600040ull, &slide, err, sizeof err) == 0 &&
          slide == 0x1c600000);
    CHECK(kaslr_slide_from_lstar(&p, 0xffffffff82000040ull, &slide, err, sizeof err) == 0 &&
          slide == 0);
    /* Not 2 MiB aligned: profile does not match the guest. */
    CHECK(kaslr_slide_from_lstar(&p, 0xffffffff9e601040ull, &slide, err, sizeof err) == -1);
    /* Beyond the 1 GiB window. */
    CHECK(kaslr_slide_from_lstar(&p, 0xffffffffc2000040ull, &slide, err, sizeof err) == -1);
}

static void test_sanity_rejects_wrong_profile(void)
{
    fixture_t f;
    fx_setup(&f, "clean");
    char err[256];
    CHECK(scan_sanity_check(&f.mem, &f.kv, err, sizeof err) == 0);

    /* Wrong slide (the original bug: host symbols used for a guest). */
    kview_t bad;
    kview_init(&bad, &f.prof, 0);
    CHECK(scan_sanity_check(&f.mem, &bad, err, sizeof err) == -1);
    /* Wrong comm offset. */
    kprofile_t p2 = f.prof;
    p2.task_comm += 8;
    kview_init(&bad, &p2, f.kv.slide);
    CHECK(scan_sanity_check(&f.mem, &bad, err, sizeof err) == -1 && strstr(err, "does not match"));
    scan_opts_t o;
    scan_opts_default(&o);
    CHECK(scan_run(&f.mem, &bad, &o, &f.r, err, sizeof err) == -1 && f.r.n == 0);
    fx_teardown(&f);
}

static void test_clean(void)
{
    fixture_t f;
    fx_setup(&f, "clean");
    CHECK(fx_scan(&f) == 0);
    CHECK(f.r.n == 0);
    CHECK(f.r.nprocs == 14);
    CHECK(f.r.syscalls_checked == 462);
    CHECK(f.r.kaslr_slide == SCENARIO_KASLR_SLIDE);
    int saw_python = 0, kthreads = 0;
    for (size_t i = 0; i < f.r.nprocs; i++) {
        const proc_entry_t *p = &f.r.procs[i];
        CHECK(p->in_task_list && p->in_proc_tree);
        kthreads += p->kernel_thread;
        if (!strcmp(p->comm, "backup.py"))
            saw_python = !strcmp(p->exe, "python3.11");
    }
    CHECK(saw_python);
    CHECK(kthreads == 5); /* swapper, kthreadd, rcu_gp, ksoftirqd, kworker */
    fx_teardown(&f);
}

static void test_syscall_table_hook(void)
{
    fixture_t f;
    fx_setup(&f, "syscall-table-hook");
    CHECK(fx_scan(&f) == 0);
    CHECK(count_check(&f.r, "syscall_table_hook") == 2);
    CHECK(f.r.n == 2);
    const finding_t *x = find_check(&f.r, "syscall_table_hook");
    CHECK(x && x->severity == SEV_HIGH && x->address >= 0xffffffffc0a00000ull);
    CHECK(x && (strstr(x->detail, "getdents64") || strstr(x->detail, "kill")));
    fx_teardown(&f);
}

static void test_inline_hook(void)
{
    fixture_t f;
    fx_setup(&f, "inline-hook");
    CHECK(fx_scan(&f) == 0);
    const finding_t *j = find_check(&f.r, "inline_hook");
    const finding_t *c = find_check(&f.r, "ftrace_redirect");
    CHECK(j && j->severity == SEV_HIGH && strstr(j->detail, "openat") &&
          strstr(j->detail, "0xffffffffc0b00000"));
    CHECK(c && c->severity == SEV_MEDIUM && strstr(c->detail, "execve"));
    CHECK(f.r.n == 2);
    fx_teardown(&f);
}

static void test_hidden_process(void)
{
    fixture_t f;
    fx_setup(&f, "hidden-process");
    CHECK(fx_scan(&f) == 0);
    CHECK(f.r.n == 1);
    const finding_t *h = find_check(&f.r, "hidden_process");
    CHECK(h && h->pid == 4242 && h->severity == SEV_HIGH && strstr(h->detail, "sysupdate"));
    CHECK(f.r.nprocs == 15);
    fx_teardown(&f);
}

static void test_masquerade(void)
{
    fixture_t f;
    fx_setup(&f, "masquerade");
    CHECK(fx_scan(&f) == 0);
    const finding_t *k = find_check(&f.r, "kthread_impersonation");
    const finding_t *m = find_check(&f.r, "comm_mismatch");
    CHECK(k && k->pid == 2077 && k->severity == SEV_MEDIUM);
    CHECK(m && m->pid == 2101 && m->severity == SEV_LOW && strstr(m->detail, "socat"));
    CHECK(f.r.n == 2);

    /* --no-exe turns these off. */
    report_clear(&f.r);
    scan_opts_t o;
    scan_opts_default(&o);
    o.check_exe = 0;
    char err[256];
    CHECK(scan_run(&f.mem, &f.kv, &o, &f.r, err, sizeof err) == 0 && f.r.n == 0);
    fx_teardown(&f);
}

static void test_rootkit_combined(void)
{
    fixture_t f;
    fx_setup(&f, "rootkit");
    CHECK(fx_scan(&f) == 0);
    CHECK(count_check(&f.r, "syscall_table_hook") == 2);
    CHECK(count_check(&f.r, "hidden_process") == 1);
    CHECK(f.r.n == 3);
    CHECK(report_max_severity(&f.r) == SEV_HIGH);
    CHECK(report_count_at_least(&f.r, SEV_HIGH) == 3);
    fx_teardown(&f);
}

static void test_list_loop_detected(void)
{
    fixture_t f;
    fx_setup(&f, "clean");
    /* Point the 4th task's tasks.next back at the 2nd: an endless loop. */
    uint64_t head = f.kv.p.init_task + f.prof.task_tasks, n1, n2, n3;
    mem_read_u64(&f.mem, head, &n1);
    mem_read_u64(&f.mem, n1, &n2);
    mem_read_u64(&f.mem, n2, &n3);
    snapshot_write_u64(&f.snap, n3, n1);
    CHECK(fx_scan(&f) == 0);
    CHECK(count_check(&f.r, "list_corruption") == 1);
    CHECK(count_check(&f.r, "hidden_process") == 0);
    fx_teardown(&f);
}

static void test_walk_limit(void)
{
    fixture_t f;
    fx_setup(&f, "clean");
    scan_opts_t o;
    scan_opts_default(&o);
    o.max_tasks = 3;
    o.check_syscalls = 0;
    char err[256];
    CHECK(scan_run(&f.mem, &f.kv, &o, &f.r, err, sizeof err) == 0);
    CHECK(f.r.truncated && count_check(&f.r, "walk_limit") >= 1);
    fx_teardown(&f);
}

static void test_broken_pointer(void)
{
    fixture_t f;
    fx_setup(&f, "clean");
    uint64_t head = f.kv.p.init_task + f.prof.task_tasks, n1;
    mem_read_u64(&f.mem, head, &n1);
    snapshot_write_u64(&f.snap, n1, 0xffff999900000000ull); /* unmapped */
    CHECK(fx_scan(&f) == 0);
    CHECK(count_check(&f.r, "walk_error") == 1);
    /* An incomplete walk must not turn every other process into a "hidden" one. */
    CHECK(count_check(&f.r, "hidden_process") == 0 && count_check(&f.r, "orphan_task") == 0);
    CHECK(count_check(&f.r, "cross_view_skipped") == 1);
    fx_teardown(&f);
}

static void test_baseline(void)
{
    fixture_t f;
    fx_setup(&f, "clean");
    char path[] = "/tmp/vmimon-bl-XXXXXX";
    int fd = mkstemp(path);
    close(fd);
    char err[256];
    CHECK(baseline_save(path, &f.mem, &f.kv, err, sizeof err) == 0);

    scan_opts_t o;
    scan_opts_default(&o);
    o.baseline = path;
    CHECK(scan_run(&f.mem, &f.kv, &o, &f.r, err, sizeof err) == 0 && f.r.n == 0);

    /* Redirect read() to write()'s handler: still inside text, so only the
     * baseline catches it. */
    uint64_t write_fn;
    mem_read_u64(&f.mem, f.kv.p.sys_call_table + 8, &write_fn);
    snapshot_write_u64(&f.snap, f.kv.p.sys_call_table, write_fn);
    report_clear(&f.r);
    CHECK(scan_run(&f.mem, &f.kv, &o, &f.r, err, sizeof err) == 0);
    CHECK(f.r.n == 1 && count_check(&f.r, "syscall_table_changed") == 1);

    report_clear(&f.r);
    o.baseline = NULL;
    CHECK(scan_run(&f.mem, &f.kv, &o, &f.r, err, sizeof err) == 0 && f.r.n == 0);

    /* Bad baseline is reported, not fatal. */
    write_file(path, "syscall_count = 3\n0 1\n");
    o.baseline = path;
    report_clear(&f.r);
    CHECK(scan_run(&f.mem, &f.kv, &o, &f.r, err, sizeof err) == 0);
    CHECK(count_check(&f.r, "baseline_error") == 1);
    unlink(path);
    fx_teardown(&f);
}

static void test_json_escaping(void)
{
    report_t r;
    report_init(&r);
    report_add(&r, SEV_LOW, "x", 5, 0x10, "t\"q", "line\nnext \x01 \\ end");
    proc_entry_t *p = report_proc(&r, 0x1000);
    p->pid = 5;
    memcpy(p->comm, "a\"b\x7f", 5);
    char *buf = NULL;
    size_t len = 0;
    FILE *f = open_memstream(&buf, &len);
    report_print_json(f, &r, "tgt", "snapshot");
    fclose(f);
    CHECK(strstr(buf, "\"title\":\"t\\\"q\""));
    CHECK(strstr(buf, "line\\nnext \\u0001 \\\\ end"));
    CHECK(strstr(buf, "\"comm\":\"a\\\"b\\u007f\""));
    CHECK(strstr(buf, "\"max_severity\":\"low\""));
    free(buf);
    report_free(&r);
}

static void test_proc_index_growth(void)
{
    report_t r;
    report_init(&r);
    for (uint64_t i = 0; i < 5000; i++) {
        proc_entry_t *p = report_proc(&r, 0xffff888100000000ull + i * 0x3000);
        if (!p) {
            CHECK(p != NULL);
            break;
        }
        p->pid = (int32_t)i;
    }
    CHECK(r.nprocs == 5000);
    CHECK(report_proc(&r, 0xffff888100000000ull + 1234 * 0x3000)->pid == 1234);
    CHECK(r.nprocs == 5000);
    report_free(&r);
}

int main(void)
{
    test_mem_helpers();
    test_snapshot_roundtrip();
    test_profile_parse();
    test_kaslr();
    test_sanity_rejects_wrong_profile();
    test_clean();
    test_syscall_table_hook();
    test_inline_hook();
    test_hidden_process();
    test_masquerade();
    test_rootkit_combined();
    test_list_loop_detected();
    test_walk_limit();
    test_broken_pointer();
    test_baseline();
    test_json_escaping();
    test_proc_index_growth();
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed ? 1 : 0;
}
