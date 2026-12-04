/*
 * vmi-monitor: agentless rootkit checks for Linux guests, from the host.
 */
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../backends/snapshot.h"
#include "../core/scan.h"
#ifdef VMIMON_HAVE_LIBVMI
#include "../backends/libvmi_backend.h"
#endif

#ifndef VMIMON_VERSION
#define VMIMON_VERSION "dev"
#endif

enum { EXIT_CLEAN = 0, EXIT_FINDINGS = 1, EXIT_ERROR = 2 };

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

#ifdef VMIMON_HAVE_LIBVMI
#define LIVE_NOTE ""
#else
#define LIVE_NOTE " [not in this build]"
#endif

static void usage(FILE *out, const char *argv0)
{
    fprintf(out,
            "Usage: %s (--domain NAME | --snapshot FILE) --profile FILE [options]\n"
            "\n"
            "Inspect a Linux guest kernel from outside the VM and report signs of rootkits:\n"
            "hooked system calls, processes hidden from the task list, and processes\n"
            "disguised as something else.\n"
            "\n"
            "Target (one of):\n"
            "  -d, --domain NAME        running KVM guest, by libvirt name (needs root)%s\n"
            "  -s, --snapshot FILE      offline memory snapshot (see tools/mkscenario)\n"
            "\n"
            "Guest kernel description:\n"
            "  -p, --profile FILE       struct offsets and symbols (tools/btf2profile.py)\n"
            "  -m, --system-map FILE    the guest's System.map; overrides symbols in the profile\n"
            "      --kaslr-slide N      KASLR offset; default: derived from the guest's LSTAR\n"
            "\n"
            "Checks:\n"
            "      --no-syscalls        skip system call table checks\n"
            "      --no-processes       skip process cross-view checks\n"
            "      --no-exe             skip process name vs executable checks\n"
            "      --baseline FILE      compare sys_call_table with a known-good baseline\n"
            "      --save-baseline FILE write the current sys_call_table as a baseline and exit\n"
            "      --max-tasks N        safety limit for list walks (default %u)\n"
            "\n"
            "Running:\n"
            "      --pause              pause the guest while scanning (consistent view)\n"
            "      --watch SECONDS      rescan every SECONDS until interrupted\n"
            "\n"
            "Output:\n"
            "      --json               JSON report (one object per scan)\n"
            "  -o, --output FILE        write the report to FILE instead of stdout\n"
            "  -v, --verbose            include the process table in text output\n"
            "      --fail-on LEVEL      exit 1 if a finding is at least LEVEL\n"
            "                           (info|low|medium|high, default medium)\n"
            "  -h, --help               show this help\n"
            "      --version            show version\n"
            "\n"
            "Exit status: 0 clean, 1 findings at or above --fail-on, 2 error.\n",
            argv0, LIVE_NOTE, SCAN_DEFAULT_MAX_TASKS);
}

static int parse_long(const char *s, long long min, long long max, long long *out)
{
    char *end;
    errno = 0;
    long long v = strtoll(s, &end, 0);
    if (errno || *s == '\0' || *end != '\0' || v < min || v > max)
        return -1;
    *out = v;
    return 0;
}

typedef struct {
    const char *domain, *snapshot, *profile, *system_map, *output, *save_baseline;
    int have_slide, json, verbose, pause, watch;
    int64_t slide;
    severity_t fail_on;
    scan_opts_t scan;
} cli_t;

enum {
    OPT_SLIDE = 256, OPT_NO_SYSCALLS, OPT_NO_PROCESSES, OPT_NO_EXE, OPT_BASELINE,
    OPT_SAVE_BASELINE, OPT_MAX_TASKS, OPT_PAUSE, OPT_WATCH, OPT_JSON, OPT_FAIL_ON, OPT_VERSION
};

static int parse_args(int argc, char **argv, cli_t *c)
{
    static const struct option opts[] = {
        {"domain", required_argument, 0, 'd'},
        {"snapshot", required_argument, 0, 's'},
        {"profile", required_argument, 0, 'p'},
        {"system-map", required_argument, 0, 'm'},
        {"kaslr-slide", required_argument, 0, OPT_SLIDE},
        {"no-syscalls", no_argument, 0, OPT_NO_SYSCALLS},
        {"no-processes", no_argument, 0, OPT_NO_PROCESSES},
        {"no-exe", no_argument, 0, OPT_NO_EXE},
        {"baseline", required_argument, 0, OPT_BASELINE},
        {"save-baseline", required_argument, 0, OPT_SAVE_BASELINE},
        {"max-tasks", required_argument, 0, OPT_MAX_TASKS},
        {"pause", no_argument, 0, OPT_PAUSE},
        {"watch", required_argument, 0, OPT_WATCH},
        {"json", no_argument, 0, OPT_JSON},
        {"output", required_argument, 0, 'o'},
        {"verbose", no_argument, 0, 'v'},
        {"fail-on", required_argument, 0, OPT_FAIL_ON},
        {"help", no_argument, 0, 'h'},
        {"version", no_argument, 0, OPT_VERSION},
        {0, 0, 0, 0},
    };
    memset(c, 0, sizeof *c);
    scan_opts_default(&c->scan);
    c->fail_on = SEV_MEDIUM;
    int ch;
    long long v;
    while ((ch = getopt_long(argc, argv, "d:s:p:m:o:vh", opts, NULL)) != -1) {
        switch (ch) {
        case 'd': c->domain = optarg; break;
        case 's': c->snapshot = optarg; break;
        case 'p': c->profile = optarg; break;
        case 'm': c->system_map = optarg; break;
        case 'o': c->output = optarg; break;
        case 'v': c->verbose = 1; break;
        case 'h': usage(stdout, argv[0]); exit(EXIT_CLEAN);
        case OPT_VERSION: printf("vmi-monitor %s\n", VMIMON_VERSION); exit(EXIT_CLEAN);
        case OPT_SLIDE:
            if (parse_long(optarg, -0x40000000LL, 0x40000000LL, &v) != 0) {
                fprintf(stderr, "error: bad --kaslr-slide '%s'\n", optarg);
                return -1;
            }
            c->slide = v;
            c->have_slide = 1;
            break;
        case OPT_NO_SYSCALLS: c->scan.check_syscalls = 0; break;
        case OPT_NO_PROCESSES: c->scan.check_processes = 0; break;
        case OPT_NO_EXE: c->scan.check_exe = 0; break;
        case OPT_BASELINE: c->scan.baseline = optarg; break;
        case OPT_SAVE_BASELINE: c->save_baseline = optarg; break;
        case OPT_MAX_TASKS:
            if (parse_long(optarg, 1, 1 << 22, &v) != 0) {
                fprintf(stderr, "error: bad --max-tasks '%s'\n", optarg);
                return -1;
            }
            c->scan.max_tasks = (uint32_t)v;
            break;
        case OPT_PAUSE: c->pause = 1; break;
        case OPT_WATCH:
            if (parse_long(optarg, 1, 86400, &v) != 0) {
                fprintf(stderr, "error: bad --watch '%s' (1..86400 seconds)\n", optarg);
                return -1;
            }
            c->watch = (int)v;
            break;
        case OPT_JSON: c->json = 1; break;
        case OPT_FAIL_ON:
            if (severity_parse(optarg, &c->fail_on) != 0) {
                fprintf(stderr, "error: bad --fail-on '%s'\n", optarg);
                return -1;
            }
            break;
        default: usage(stderr, argv[0]); return -1;
        }
    }
    if (optind != argc) {
        fprintf(stderr, "error: unexpected argument '%s'\n", argv[optind]);
        return -1;
    }
    if (!!c->domain == !!c->snapshot) {
        fprintf(stderr, "error: give exactly one of --domain or --snapshot (see --help)\n");
        return -1;
    }
    if (!c->profile) {
        fprintf(stderr, "error: --profile is required (see --help)\n");
        return -1;
    }
    return 0;
}

/* One target, whichever backend. */
typedef struct {
    memsrc_t mem;
    snapshot_t snap;
#ifdef VMIMON_HAVE_LIBVMI
    lvmi_t *lv;
#endif
    const char *name;
    const char *backend;
} target_t;

static int target_open(const cli_t *c, const kprofile_t *prof, target_t *t, kview_t *kv,
                       char *err, size_t errlen)
{
    memset(t, 0, sizeof *t);
    uint64_t lstar = 0;
    if (c->snapshot) {
        if (snapshot_load(&t->snap, c->snapshot, err, errlen) != 0)
            return -1;
        t->mem = snapshot_memsrc(&t->snap);
        t->name = c->snapshot;
        t->backend = "snapshot";
        lstar = t->snap.lstar;
    } else {
#ifdef VMIMON_HAVE_LIBVMI
        t->lv = lvmi_open(c->domain, err, errlen);
        if (!t->lv)
            return -1;
        t->mem = lvmi_memsrc(t->lv);
        t->name = c->domain;
        t->backend = "libvmi-kvm";
        if (!c->have_slide && lvmi_read_lstar(t->lv, &lstar) != 0) {
            snprintf(err, errlen, "cannot read LSTAR; pass --kaslr-slide");
            return -1;
        }
#else
        snprintf(err, errlen, "this build has no LibVMI support; rebuild with LibVMI "
                 "installed, or use --snapshot");
        return -1;
#endif
    }

    int64_t slide = c->slide;
    if (!c->have_slide) {
        if (lstar == 0 && c->snapshot) {
            slide = 0; /* snapshot without register state: assume no KASLR */
        } else if (kaslr_slide_from_lstar(prof, lstar, &slide, err, errlen) != 0) {
            return -1;
        }
    }
    kview_init(kv, prof, slide);

#ifdef VMIMON_HAVE_LIBVMI
    if (t->lv && lvmi_select_kernel_dtb(t->lv, kv->p.init_task, err, errlen) != 0)
        return -1;
#endif
    return 0;
}

static void target_close(target_t *t)
{
#ifdef VMIMON_HAVE_LIBVMI
    lvmi_close(t->lv);
#endif
    snapshot_free(&t->snap);
}

static int target_pause(target_t *t, int on)
{
#ifdef VMIMON_HAVE_LIBVMI
    if (t->lv)
        return on ? lvmi_pause(t->lv) : lvmi_resume(t->lv);
#else
    (void)on;
#endif
    (void)t;
    return 0;
}

int main(int argc, char **argv)
{
    cli_t c;
    if (parse_args(argc, argv, &c) != 0)
        return EXIT_ERROR;

    char err[512];
    kprofile_t prof;
    if (profile_load(c.profile, &prof, err, sizeof err) != 0 ||
        (c.system_map && profile_load_system_map(c.system_map, &prof, err, sizeof err) != 0) ||
        profile_validate(&prof, err, sizeof err) != 0) {
        fprintf(stderr, "error: %s\n", err);
        return EXIT_ERROR;
    }

    target_t t;
    kview_t kv;
    if (target_open(&c, &prof, &t, &kv, err, sizeof err) != 0) {
        fprintf(stderr, "error: %s\n", err);
        target_close(&t);
        return EXIT_ERROR;
    }

    int rc = EXIT_CLEAN;
    if (c.save_baseline) {
        if (scan_sanity_check(&t.mem, &kv, err, sizeof err) != 0 ||
            baseline_save(c.save_baseline, &t.mem, &kv, err, sizeof err) != 0) {
            fprintf(stderr, "error: %s\n", err);
            rc = EXIT_ERROR;
        } else {
            fprintf(stderr, "wrote baseline of %" PRIu32 " syscalls to %s\n", prof.syscall_count,
                    c.save_baseline);
        }
        target_close(&t);
        return rc;
    }

    FILE *out = stdout;
    if (c.output && !(out = fopen(c.output, "w"))) {
        fprintf(stderr, "error: cannot write %s: %s\n", c.output, strerror(errno));
        target_close(&t);
        return EXIT_ERROR;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    report_t r;
    report_init(&r);
    do {
        report_clear(&r);
        if (c.pause && target_pause(&t, 1) != 0) {
            fprintf(stderr, "error: could not pause the guest\n");
            rc = EXIT_ERROR;
            break;
        }
        int sr = scan_run(&t.mem, &kv, &c.scan, &r, err, sizeof err);
        if (c.pause)
            target_pause(&t, 0);
        if (sr != 0) {
            fprintf(stderr, "error: %s\n", err);
            rc = EXIT_ERROR;
            break;
        }
        if (c.json)
            report_print_json(out, &r, t.name, t.backend);
        else
            report_print_text(out, &r, t.name, c.verbose);
        fflush(out);
        if (report_count_at_least(&r, c.fail_on) > 0)
            rc = EXIT_FINDINGS;
        for (int s = 0; c.watch && s < c.watch && !g_stop; s++)
            sleep(1);
    } while (c.watch && !g_stop);

    report_free(&r);
    if (out != stdout)
        fclose(out);
    target_close(&t);
    return rc;
}
