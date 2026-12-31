/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * How a vCPU waits, for a lock with WFE or for an interrupt with WFI, while
 * nobody else wants its CPU.
 */

/* Trim content when built for the test harness. */
#ifdef __XEN__
#include <xen/param.h>
#include <xen/perfc.h>
#include <xen/sched.h>
#include <xen/softirq.h>

#include <asm/event.h>
#include <asm/vwfi.h>
#endif

/*
 * The longest that a vCPU spins before it blocks, and the shortest if it spins
 * at all.  KVM on Arm has the same limits:
 * https://docs.kernel.org/virt/kvm/halt-polling.html
 */
static unsigned int __read_mostly opt_vwfi_spin_us = 500;
integer_runtime_param("vwfi-spin-us", opt_vwfi_spin_us);
#define VWFI_SPIN_MIN MICROSECS(10)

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
 * Set how long to spin for this time, and return it, 0 if not at all.  Spin for
 * longer than last time if the vCPU blocked then but was woken soon enough for
 * the longest spin to have caught it, and for less if it was not.
 */
static s_time_t vwfi_update_spin_time(struct vcpu *v, s_time_t now)
{
    s_time_t max = MICROSECS(opt_vwfi_spin_us);
    s_time_t spin = v->arch.spin_time;
    /* Negative if the vCPU has been running ever since. */
    s_time_t waited = v->runstate.state_entry_time - v->arch.wait_start;

    if ( waited > max )
        spin = spin > VWFI_SPIN_MIN ? spin / 2 : 0;
    else if ( waited > 0 )
        spin = max(spin * 2, VWFI_SPIN_MIN);

    v->arch.wait_start = now;
    v->arch.spin_time = min(spin, max);

    /* vwfi=native turns this off, but PSCI's CPU_SUSPEND still gets here. */
    if ( !(v->arch.hcr_el2 & HCR_TWI) )
        return 0;

    return v->arch.spin_time;
}

/*
 * Give an event the chance to arrive before the vCPU blocks.  Many come within
 * microseconds, which is less than it takes to switch to the idle vCPU, be
 * woken by an IPI and switch back.
 */
bool vwfi_spin(struct vcpu *v)
{
    unsigned int cpu = smp_processor_id();
    s_time_t now = NOW(), spin = vwfi_update_spin_time(v, now);

    if ( !spin )
        return false;

    while ( read_atomic(&v->sched_unit->may_spin) && !softirq_pending(cpu) &&
            NOW() < now + spin )
    {
        /* Nobody has sent an event since the last look for one. */
        if ( read_atomic(&v->spinning) )
        {
            cpu_relax();
            continue;
        }

        write_atomic(&v->spinning, true);
        /* Pairs with the barrier in vwfi_kick(). */
        smp_mb();
        if ( local_events_need_delivery_nomask() )
            break;
    }

    write_atomic(&v->spinning, false);
    /* There was no IPI for an event that came before this. */
    smp_mb();
    if ( !local_events_need_delivery_nomask() )
        return false;

    perfc_incr(vwfi_spin_event);

    return true;
}

bool vwfi_kick(struct vcpu *v)
{
    /* Pairs with the barriers in vwfi_spin(). */
    smp_mb();
    if ( !read_atomic(&v->spinning) )
        return false;

    write_atomic(&v->spinning, false);

    return true;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
