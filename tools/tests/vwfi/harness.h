/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for how an Arm vCPU waits.
 */

#ifndef TEST_HARNESS_H
#define TEST_HARNESS_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include <xen-tools/common-macros.h>

#define __read_mostly
#define integer_runtime_param(name, var)
#define perfc_incr(counter)

/* The C library has one too. */
#define register_t uint64_t

typedef int64_t s_time_t;

#define MICROSECS(us) ((s_time_t)((us) * 1000ULL))

#define HCR_TWI (1U << 13)
#define HCR_TWE (1U << 14)

struct sched_unit {
    bool nobody_waiting;
    bool may_spin;
};

struct vcpu {
    struct sched_unit *sched_unit;
    struct {
        s_time_t state_entry_time;
    } runstate;
    bool spinning;
    struct {
        register_t hcr_el2;
        s_time_t spin_time;
        s_time_t wait_start;
    } arch;
};

/* What the CPU runs with, which v->arch.hcr_el2 is a copy of. */
static register_t hcr_el2;

static void vcpu_hcr_set_flags(struct vcpu *v, register_t flags)
{
    v->arch.hcr_el2 |= flags;
    hcr_el2 = v->arch.hcr_el2;
}

static void vcpu_hcr_clear_flags(struct vcpu *v, register_t flags)
{
    v->arch.hcr_el2 &= ~flags;
    hcr_el2 = v->arch.hcr_el2;
}

static bool event_pending, softirq;
static s_time_t clock_now;

/*
 * Another CPU can send an event at any time.  The vCPU calls this before each
 * thing it does that the order matters to, and the test acts as the other CPU
 * from there.
 */
static void step(void);

static bool read_atomic(const bool *p)
{
    step();
    return *p;
}

static void write_atomic(bool *p, bool val)
{
    step();
    *p = val;
}

static void smp_mb(void)
{
    step();
}

static void cpu_relax(void)
{
    step();
}

static unsigned int smp_processor_id(void)
{
    return 0;
}

static bool softirq_pending(unsigned int cpu)
{
    step();
    return softirq;
}

static bool local_events_need_delivery_nomask(void)
{
    step();
    return event_pending;
}

/* A microsecond passes each time. */
static s_time_t NOW(void)
{
    step();
    return clock_now += MICROSECS(1);
}

#endif /* TEST_HARNESS_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
