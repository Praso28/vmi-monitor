/*
 * scenario.h - build synthetic guest kernel memory for tests and the demo.
 *
 * The result is NOT a real kernel. It is just enough memory, laid out the way
 * the detectors expect (task lists, children/sibling lists, sys_call_table,
 * handler prologues, exe_file chains), to exercise every check with a known
 * answer. Offsets and addresses are made up but follow x86_64 conventions.
 */
#ifndef VMIMON_SCENARIO_H
#define VMIMON_SCENARIO_H

#include "../src/backends/snapshot.h"
#include "../src/core/profile.h"

typedef struct {
    const char *name;
    const char *description;
} scenario_info_t;

extern const scenario_info_t SCENARIOS[];
extern const size_t NUM_SCENARIOS;

/* Build scenario `name` into s (initialised by the caller) and fill prof
 * with link-time symbols and offsets. Returns -1 for an unknown name. */
int scenario_build(const char *name, snapshot_t *s, kprofile_t *prof);

/* KASLR slide baked into every scenario's LSTAR. */
#define SCENARIO_KASLR_SLIDE 0x1c600000ll

#endif
