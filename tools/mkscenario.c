/*
 * mkscenario: write synthetic guest memory snapshots and matching profiles.
 *
 *   mkscenario --list
 *   mkscenario NAME OUTDIR     writes OUTDIR/NAME.snap and OUTDIR/NAME.profile
 *   mkscenario --all OUTDIR
 */
#include <stdio.h>
#include <string.h>

#include "scenario.h"

static int write_one(const char *name, const char *dir)
{
    snapshot_t s;
    kprofile_t p;
    snapshot_init(&s);
    if (scenario_build(name, &s, &p) != 0) {
        fprintf(stderr, "unknown scenario '%s' (try --list)\n", name);
        return 1;
    }
    char path[1024];
    snprintf(path, sizeof path, "%s/%s.snap", dir, name);
    int rc = 0;
    if (snapshot_save(&s, path) != 0) {
        fprintf(stderr, "cannot write %s\n", path);
        rc = 1;
    }
    snprintf(path, sizeof path, "%s/%s.profile", dir, name);
    FILE *f = fopen(path, "w");
    if (!f) {
        fprintf(stderr, "cannot write %s\n", path);
        rc = 1;
    } else {
        fprintf(f, "# Synthetic profile for scenario '%s' (made-up offsets, not a real kernel)\n",
                name);
        profile_write(f, &p);
        if (fclose(f) != 0)
            rc = 1;
    }
    snapshot_free(&s);
    return rc;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--list")) {
        for (size_t i = 0; i < NUM_SCENARIOS; i++)
            printf("%-20s %s\n", SCENARIOS[i].name, SCENARIOS[i].description);
        return 0;
    }
    if (argc == 3 && !strcmp(argv[1], "--all")) {
        int rc = 0;
        for (size_t i = 0; i < NUM_SCENARIOS; i++)
            rc |= write_one(SCENARIOS[i].name, argv[2]);
        return rc;
    }
    if (argc == 3)
        return write_one(argv[1], argv[2]);
    fprintf(stderr, "usage: %s --list | NAME OUTDIR | --all OUTDIR\n", argv[0]);
    return 2;
}
