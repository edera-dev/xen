/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for how an Arm vCPU waits.
 */

#include "harness.h"

#include "../../xen/arch/arm/vwfi.c"

/* A bit that is neither trap, which has to stay as it is. */
#define HCR_OTHER (1U << 31)

static bool test_wfe_trap(void)
{
    static const struct {
        const char *name;
        bool nobody_waiting;
        register_t traps;
        register_t expected_traps;
    } tests[] = {
        {
            .name = "alone, trapped",
            .nobody_waiting = true,
            .traps = HCR_TWI | HCR_TWE,
            .expected_traps = HCR_TWI,
        },
        {
            .name = "alone, not trapped",
            .nobody_waiting = true,
            .traps = HCR_TWI,
            .expected_traps = HCR_TWI,
        },
        {
            .name = "not alone, trapped",
            .traps = HCR_TWI | HCR_TWE,
            .expected_traps = HCR_TWI | HCR_TWE,
        },
        {
            .name = "not alone, not trapped",
            .traps = HCR_TWI,
            .expected_traps = HCR_TWI | HCR_TWE,
        },
        {
            .name = "alone, vwfi=native",
            .nobody_waiting = true,
            .traps = 0,
            .expected_traps = 0,
        },
        {
            .name = "not alone, vwfi=native",
            .traps = 0,
            .expected_traps = 0,
        },
    };
    bool pass = true;

    for ( unsigned int i = 0; i < ARRAY_SIZE(tests); i++ )
    {
        struct sched_unit unit = { .nobody_waiting = tests[i].nobody_waiting };
        struct vcpu v = {
            .sched_unit = &unit,
            .arch.hcr_el2 = HCR_OTHER | tests[i].traps,
        };
        register_t expected = HCR_OTHER | tests[i].expected_traps;

        hcr_el2 = v.arch.hcr_el2;
        vwfi_update_wfe_trap(&v);

        if ( hcr_el2 == expected && v.arch.hcr_el2 == expected )
            printf("PASS: WFE trap, %s\n", tests[i].name);
        else
        {
            printf("FAIL: WFE trap, %s: "
                   "HCR_EL2 %#lx, its copy %#lx, expected %#lx\n",
                   tests[i].name, (unsigned long)hcr_el2,
                   (unsigned long)v.arch.hcr_el2, (unsigned long)expected);
            pass = false;
        }
    }

    return pass;
}

static bool test_spin_time(void)
{
    static const struct {
        const char *name;
        /* vwfi-spin-us, the last spin, and how long the vCPU waited then. */
        int max_us, last_spin_us, waited_us;
        int expected_spin_us;
    } tests[] = {
        {
            .name = "never spun, woken soon",
            .max_us = 500, .last_spin_us = 0, .waited_us = 20,
            .expected_spin_us = 10,
        },
        {
            .name = "never spun, woken late",
            .max_us = 500, .last_spin_us = 0, .waited_us = 501,
            .expected_spin_us = 0,
        },
        {
            .name = "woken soon",
            .max_us = 500, .last_spin_us = 40, .waited_us = 100,
            .expected_spin_us = 80,
        },
        {
            .name = "woken as late as can be caught",
            .max_us = 500, .last_spin_us = 40, .waited_us = 500,
            .expected_spin_us = 80,
        },
        {
            .name = "woken soon, close to the longest spin",
            .max_us = 500, .last_spin_us = 320, .waited_us = 400,
            .expected_spin_us = 500,
        },
        {
            .name = "woken soon, at the longest spin",
            .max_us = 500, .last_spin_us = 500, .waited_us = 499,
            .expected_spin_us = 500,
        },
        {
            .name = "woken late",
            .max_us = 500, .last_spin_us = 80, .waited_us = 501,
            .expected_spin_us = 40,
        },
        {
            .name = "woken late, at the shortest spin",
            .max_us = 500, .last_spin_us = 10, .waited_us = 501,
            .expected_spin_us = 0,
        },
        {
            .name = "did not block",
            .max_us = 500, .last_spin_us = 80, .waited_us = -100,
            .expected_spin_us = 80,
        },
        {
            .name = "did not block, vwfi-spin-us lowered",
            .max_us = 50, .last_spin_us = 80, .waited_us = -100,
            .expected_spin_us = 50,
        },
        {
            .name = "woken soon, vwfi-spin-us=0",
            .max_us = 0, .last_spin_us = 80, .waited_us = 20,
            .expected_spin_us = 0,
        },
        {
            .name = "did not block, vwfi-spin-us=0",
            .max_us = 0, .last_spin_us = 80, .waited_us = -100,
            .expected_spin_us = 0,
        },
    };
    bool pass = true;

    for ( unsigned int i = 0; i < ARRAY_SIZE(tests); i++ )
    {
        s_time_t last = MICROSECS(1000000), now = MICROSECS(2000000), spin;
        struct sched_unit unit = { .may_spin = true };
        struct vcpu v = {
            .sched_unit = &unit,
            .runstate.state_entry_time = last + tests[i].waited_us * 1000,
            .arch = {
                .hcr_el2 = HCR_TWI,
                .spin_time = MICROSECS(tests[i].last_spin_us),
                .wait_start = last,
            },
        };

        opt_vwfi_spin_us = tests[i].max_us;
        spin = vwfi_update_spin_time(&v, now);

        if ( spin == MICROSECS(tests[i].expected_spin_us) &&
             v.arch.spin_time == spin && v.arch.wait_start == now )
            printf("PASS: spin time, %s\n", tests[i].name);
        else
        {
            printf("FAIL: spin time, %s: %ld ns, expected %d us\n",
                   tests[i].name, (long)spin, tests[i].expected_spin_us);
            pass = false;
        }
    }

    return pass;
}

/*
 * What another CPU does, each just before the given step() of the vCPU.  The
 * first step is 1, and 0 is never.
 */
struct at_step {
    unsigned int event, kick, softirq, wants_cpu;
};

static struct at_step at_step;
static unsigned int steps;
/* The other CPU found that the vCPU didn't spin, so it sends an IPI. */
static bool ipi;

static struct sched_unit unit;
static struct vcpu vcpu = { .sched_unit = &unit };

static void step(void)
{
    static bool other_cpu;

    /* What the other CPU does takes no steps. */
    if ( other_cpu )
        return;

    steps++;
    if ( steps == at_step.event )
        event_pending = true;
    if ( steps == at_step.softirq )
        softirq = true;
    if ( steps == at_step.wants_cpu )
        unit.may_spin = false;
    if ( steps == at_step.kick )
    {
        other_cpu = true;
        ipi = !vwfi_kick(&vcpu);
        other_cpu = false;
    }
}

/* The longest that the vCPU spins here. */
#define SPIN_TIME MICROSECS(20)

static bool spin(struct at_step what, bool may_spin, register_t traps)
{
    opt_vwfi_spin_us = 500;
    vcpu.arch.spin_time = SPIN_TIME;
    /* It has been running ever since it last waited, which keeps spin_time. */
    vcpu.arch.wait_start = vcpu.runstate.state_entry_time + 1;
    vcpu.arch.hcr_el2 = traps;
    unit.may_spin = may_spin;
    event_pending = softirq = ipi = false;
    at_step = what;
    steps = 0;

    return vwfi_spin(&vcpu);
}

static bool test_spin(void)
{
    static const struct {
        const char *name;
        bool may_not_spin, native;
        struct at_step at_step;
        /* Whether it finds an event, and whether it spins for SPIN_TIME. */
        bool expected_event, expected_full_spin;
    } tests[] = {
        {
            .name = "nothing happens",
            .expected_full_spin = true,
        },
        {
            .name = "may not spin",
            .may_not_spin = true,
        },
        {
            .name = "vwfi=native",
            .native = true,
        },
        {
            .name = "event is there already",
            .at_step = { .event = 1 },
            .expected_event = true,
        },
        {
            .name = "event arrives",
            .at_step = { .event = 20, .kick = 21 },
            .expected_event = true,
        },
        {
            .name = "kicked without an event",
            .at_step = { .kick = 20 },
            .expected_full_spin = true,
        },
        {
            .name = "the CPU has to do something else",
            .at_step = { .softirq = 20 },
        },
        {
            .name = "another vCPU wants the CPU",
            .at_step = { .wants_cpu = 20 },
        },
    };
    bool pass = true;

    for ( unsigned int i = 0; i < ARRAY_SIZE(tests); i++ )
    {
        s_time_t start = clock_now;
        bool event = spin(tests[i].at_step, !tests[i].may_not_spin,
                          tests[i].native ? 0 : HCR_TWI);
        bool full_spin = clock_now - start > SPIN_TIME;

        if ( event == tests[i].expected_event &&
             full_spin == tests[i].expected_full_spin &&
             !vcpu.spinning && !ipi )
            printf("PASS: spin, %s\n", tests[i].name);
        else
        {
            printf("FAIL: spin, %s: event %d, %ld ns, spinning %d, IPI %d\n",
                   tests[i].name, event, (long)(clock_now - start),
                   vcpu.spinning, ipi);
            pass = false;
        }
    }

    return pass;
}

/*
 * Have an event and the kick that follows it come in at every step in turn.
 * The vCPU has to find the event, and soon after the kick.  If it is done
 * before the kick, it may be back in the guest, and has to be sent an IPI.
 */
static bool test_event_at_any_step(void)
{
    /* Two turns of its loop. */
    const unsigned int soon = 10;
    unsigned int last_step, event, kick;
    bool pass = true;

    spin((struct at_step){ 0 }, true, HCR_TWI);
    last_step = steps;

    for ( event = 1; event <= last_step; event++ )
        for ( kick = event; kick <= last_step + 1; kick++ )
        {
            bool found = spin((struct at_step){ .event = event, .kick = kick },
                              true, HCR_TWI);
            bool kicked = steps >= kick;

            if ( !kicked )
                ipi = !vwfi_kick(&vcpu);

            if ( !found || (kicked ? steps > kick + soon : !ipi) )
            {
                printf("FAIL: spin, event at step %u, kick at %u: "
                       "found %d, IPI %d, done at %u\n",
                       event, kick, found, ipi, steps);
                pass = false;
            }
        }

    if ( pass )
        printf("PASS: spin, an event and its kick at any of %u steps\n",
               last_step);

    return pass;
}

int main(void)
{
    bool pass = true;

    pass &= test_wfe_trap();
    pass &= test_spin_time();
    pass &= test_spin();
    pass &= test_event_at_any_step();

    return pass ? EXIT_SUCCESS : EXIT_FAILURE;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
