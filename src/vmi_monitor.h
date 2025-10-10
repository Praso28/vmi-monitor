#ifndef VMI_MONITOR_H
#define VMI_MONITOR_H

#include <libvmi/libvmi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <sys/mman.h>
#include <inttypes.h>
#include <signal.h>
#include <unistd.h>
#include "config.h"

// Function declarations
void print_process_list(vmi_instance_t vmi);
void setup_syscall_monitoring(vmi_instance_t vmi);
void detect_rootkit(vmi_instance_t vmi);
void detect_process_hollowing(vmi_instance_t vmi);
void cleanup_monitor(vmi_instance_t vmi);

// Global variables
extern vmi_instance_t vmi;
extern int interrupted;

#endif // VMI_MONITOR_H