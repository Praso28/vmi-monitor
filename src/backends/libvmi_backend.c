#include "libvmi_backend.h"

#include <libvmi/libvmi.h>
#include <stdio.h>
#include <stdlib.h>

struct lvmi {
    vmi_instance_t vmi;
    addr_t dtb;
    int paused;
};

static const char *init_error_str(vmi_init_error_t e)
{
    switch (e) {
    case VMI_INIT_ERROR_DRIVER_NOT_DETECTED: return "no hypervisor driver detected";
    case VMI_INIT_ERROR_DRIVER: return "hypervisor driver failed to initialise";
    case VMI_INIT_ERROR_VM_NOT_FOUND: return "VM not found (is it running? check `virsh list`)";
    case VMI_INIT_ERROR_PAGING: return "could not determine guest paging mode";
    default: return "LibVMI initialisation failed";
    }
}

lvmi_t *lvmi_open(const char *domain, char *err, size_t errlen)
{
    lvmi_t *l = calloc(1, sizeof *l);
    if (!l) {
        snprintf(err, errlen, "out of memory");
        return NULL;
    }
    vmi_init_error_t ie = VMI_INIT_ERROR_NONE;
    if (vmi_init(&l->vmi, VMI_KVM, domain, VMI_INIT_DOMAINNAME, NULL, &ie) != VMI_SUCCESS) {
        snprintf(err, errlen, "%s: %s", domain, init_error_str(ie));
        free(l);
        return NULL;
    }
    if (vmi_init_paging(l->vmi, 0) == VMI_PM_UNKNOWN) {
        snprintf(err, errlen, "%s: could not determine guest paging mode", domain);
        vmi_destroy(l->vmi);
        free(l);
        return NULL;
    }
    return l;
}

static int read_with_dtb(lvmi_t *l, addr_t dtb, uint64_t va, void *buf, size_t len)
{
    ACCESS_CONTEXT(ctx, .translate_mechanism = VMI_TM_PROCESS_DTB, .dtb = dtb, .addr = va);
    size_t got = 0;
    if (vmi_read(l->vmi, &ctx, len, buf, &got) != VMI_SUCCESS || got != len)
        return -1;
    return 0;
}

int lvmi_select_kernel_dtb(lvmi_t *l, uint64_t known_kva, char *err, size_t errlen)
{
    uint64_t cr3 = 0;
    if (vmi_get_vcpureg(l->vmi, &cr3, CR3, 0) != VMI_SUCCESS) {
        snprintf(err, errlen, "cannot read CR3 of vCPU 0");
        return -1;
    }
    /* Low 12 bits hold the PCID. With KPTI, a vCPU stopped in user mode has
     * the user page table loaded, which is the kernel one with bit 12 set. */
    const addr_t candidates[] = {cr3 & ~0xfffull, cr3 & ~0x1fffull};
    for (size_t i = 0; i < 2; i++) {
        uint8_t probe[8];
        if (read_with_dtb(l, candidates[i], known_kva, probe, sizeof probe) == 0) {
            l->dtb = candidates[i];
            return 0;
        }
    }
    snprintf(err, errlen, "kernel address 0x%llx is not mapped via CR3 0x%llx "
             "(wrong System.map or KASLR slide?)", (unsigned long long)known_kva,
             (unsigned long long)cr3);
    return -1;
}

int lvmi_read_lstar(lvmi_t *l, uint64_t *lstar)
{
    return vmi_get_vcpureg(l->vmi, lstar, MSR_LSTAR, 0) == VMI_SUCCESS ? 0 : -1;
}

int lvmi_pause(lvmi_t *l)
{
    if (l->paused)
        return 0;
    if (vmi_pause_vm(l->vmi) != VMI_SUCCESS)
        return -1;
    l->paused = 1;
    return 0;
}

int lvmi_resume(lvmi_t *l)
{
    if (!l->paused)
        return 0;
    if (vmi_resume_vm(l->vmi) != VMI_SUCCESS)
        return -1;
    l->paused = 0;
    return 0;
}

static int lvmi_read(void *ctx, gva_t va, void *buf, size_t len)
{
    lvmi_t *l = ctx;
    return l->dtb ? read_with_dtb(l, l->dtb, va, buf, len) : -1;
}

memsrc_t lvmi_memsrc(lvmi_t *l)
{
    memsrc_t m = {lvmi_read, l};
    return m;
}

void lvmi_close(lvmi_t *l)
{
    if (!l)
        return;
    lvmi_resume(l);
    vmi_destroy(l->vmi);
    free(l);
}
