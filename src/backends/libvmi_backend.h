#ifndef VMIMON_LIBVMI_BACKEND_H
#define VMIMON_LIBVMI_BACKEND_H

#include <stddef.h>
#include <stdint.h>

#include "../core/memsrc.h"

typedef struct lvmi lvmi_t;

/* Attach to a running KVM guest by libvirt domain name. Uses LibVMI only for
 * paging and raw memory access: kernel addresses are translated through the
 * guest's own page tables (CR3 of vCPU 0), so no LibVMI OS profile is needed.
 * known_kva is a kernel address that must be readable (init_task) and is used
 * to pick the kernel page table when KPTI is active. */
lvmi_t *lvmi_open(const char *domain, char *err, size_t errlen);
int lvmi_select_kernel_dtb(lvmi_t *l, uint64_t known_kva, char *err, size_t errlen);
int lvmi_read_lstar(lvmi_t *l, uint64_t *lstar);
int lvmi_pause(lvmi_t *l);
int lvmi_resume(lvmi_t *l);
memsrc_t lvmi_memsrc(lvmi_t *l);
void lvmi_close(lvmi_t *l);

#endif
