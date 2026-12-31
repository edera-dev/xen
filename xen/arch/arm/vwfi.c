/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * How a vCPU waits, for a lock with WFE or for an interrupt with WFI, while
 * nobody else wants its CPU.
 */

/* Trim content when built for the test harness. */
#ifdef __XEN__
#include <xen/sched.h>

#include <asm/vwfi.h>
#endif

/*
 * Trap WFE only if yielding would let somebody else run.  A vCPU waiting for a
 * lock runs WFE over and over, and each trap costs it a scheduler run.
 */
void vwfi_update_wfe_trap(struct vcpu *v)
{
    bool trap = !read_atomic(&v->sched_unit->nobody_waiting);

    /* Neither WFI nor WFE is ever trapped with vwfi=native. */
    if ( !(v->arch.hcr_el2 & HCR_TWI) )
        return;

    if ( trap && !(v->arch.hcr_el2 & HCR_TWE) )
        vcpu_hcr_set_flags(v, HCR_TWE);
    else if ( !trap && (v->arch.hcr_el2 & HCR_TWE) )
        vcpu_hcr_clear_flags(v, HCR_TWE);
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
