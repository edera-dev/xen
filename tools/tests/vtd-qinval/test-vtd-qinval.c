/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for the VT-d invalidation queue.  Each invalidation must reach
 * the IOMMU together with its wait descriptor in one IQT write, and must not
 * return before the IOMMU has run both.  The tail kept in memory must follow
 * the ring around, and the head kept in memory must be read again from IQH
 * before the ring is taken as full, so that no entry the IOMMU has not run
 * yet is written over.  The fake IOMMU either runs the queue as soon as IQT
 * is written, or one entry each time the CPU waits.
 */

#include <stdarg.h>

#include "harness.h"

#define MAX_ENTRIES 4096
#define MAX_RAN     (3 * MAX_ENTRIES)

/* 200 CPUs need a two-page ring, so the tests cross a page boundary. */
#define NR_CPUS 200

static const char *test_name;

bool iommu_qinval;
unsigned int iommu_dev_iotlb_timeout = 1000;

static struct vtd_iommu iommu;

static struct {
    uint64_t iqa;
    /* Entry indexes, not the byte offsets in the registers. */
    unsigned int iqh, iqt;
    uint32_t gsts;
    /* Whether the queue runs at each IQT write, or one entry per wait. */
    bool eager;
    unsigned int iqt_writes, iqh_reads;
    /* The entries as they were handed over, and how many changed since. */
    struct qinval_entry owned[MAX_ENTRIES];
    unsigned int overwritten;
    /* What the IOMMU ran, in order. */
    struct {
        unsigned int slot;
        struct qinval_entry e;
    } ran[MAX_RAN];
    unsigned int nr_ran;
} hw;

static unsigned int printks, relaxes;

void printk(const char *fmt, ...)
{
    printks++;
}

s_time_t NOW(void)
{
    return 0;
}

unsigned int num_present_cpus(void)
{
    return NR_CPUS;
}

int flush_context_qi(void)
{
    return 0;
}

int flush_iotlb_qi(void)
{
    return 0;
}

paddr_t alloc_pgtable_maddr(unsigned long npages, unsigned int node)
{
    void *p;
    int rc = posix_memalign(&p, PAGE_SIZE, npages * PAGE_SIZE);

    assert(!rc);
    memset(p, 0, npages * PAGE_SIZE);

    return (uintptr_t)p;
}

static struct qinval_entry *ring(void)
{
    return (struct qinval_entry *)(uintptr_t)(hw.iqa & PAGE_MASK);
}

static bool hw_step(void)
{
    struct qinval_entry *e;

    if ( !(hw.gsts & DMA_GSTS_QIES) || hw.iqh == hw.iqt )
        return false;

    e = &ring()[hw.iqh];
    if ( memcmp(e, &hw.owned[hw.iqh], sizeof(*e)) )
        hw.overwritten++;

    assert(hw.nr_ran < MAX_RAN);
    hw.ran[hw.nr_ran].slot = hw.iqh;
    hw.ran[hw.nr_ran].e = *e;
    hw.nr_ran++;

    if ( e->q.inv_wait_dsc.lo.type == TYPE_INVAL_WAIT &&
         e->q.inv_wait_dsc.lo.sw )
        *(uint32_t *)(uintptr_t)e->q.inv_wait_dsc.hi.saddr =
            e->q.inv_wait_dsc.lo.sdata;

    hw.iqh = (hw.iqh + 1) % qi_entry_nr;

    return true;
}

void cpu_relax(void)
{
    /* An IOMMU that never finishes would hang the test instead. */
    relaxes++;
    assert(relaxes < 1000000);
    hw_step();
}

static void hw_write_iqt(uint64_t val)
{
    unsigned int i, tail = val / sizeof(struct qinval_entry);

    assert(!(val % sizeof(struct qinval_entry)));
    assert(tail < qi_entry_nr);

    for ( i = hw.iqt; i != tail; i = (i + 1) % qi_entry_nr )
        hw.owned[i] = ring()[i];

    hw.iqt = tail;
    hw.iqt_writes++;

    if ( hw.eager )
        while ( hw_step() )
            ;
}

uint32_t dmar_readl(void *reg, unsigned int offset)
{
    assert(reg == &hw);

    switch ( offset )
    {
    case DMAR_GSTS_REG:
        return hw.gsts;

    case DMAR_IQH_REG:
        hw.iqh_reads++;
        return hw.iqh * sizeof(struct qinval_entry);

    case DMAR_IQT_REG:
        return hw.iqt * sizeof(struct qinval_entry);
    }

    assert(!"register read");
    return 0;
}

uint64_t dmar_readq(void *reg, unsigned int offset)
{
    switch ( offset )
    {
    case DMAR_CAP_REG:
        return 0;

    case DMAR_IQA_REG:
        return hw.iqa;
    }

    return dmar_readl(reg, offset);
}

void dmar_writel(void *reg, unsigned int offset, uint32_t val)
{
    assert(reg == &hw);

    switch ( offset )
    {
    case DMAR_GCMD_REG:
        if ( val & DMA_GCMD_QIE )
            hw.gsts |= DMA_GSTS_QIES;
        else
            hw.gsts &= ~DMA_GSTS_QIES;
        return;

    case DMAR_IQT_REG:
        hw_write_iqt(val);
        return;
    }

    assert(!"register write");
}

void dmar_writeq(void *reg, unsigned int offset, uint64_t val)
{
    assert(reg == &hw);

    switch ( offset )
    {
    case DMAR_IQA_REG:
        /* As the VT-d spec has it, a write to IQA resets IQH and IQT. */
        hw.iqa = val;
        hw.iqh = hw.iqt = 0;
        return;

    case DMAR_IQT_REG:
        hw_write_iqt(val);
        return;
    }

    assert(!"register write");
}

/*
 * Entries first to last - 1, wrapping, handed to the IOMMU but not yet run,
 * each an IEC invalidation whose index is its slot.
 */
static void hw_queue_markers(unsigned int first, unsigned int last)
{
    unsigned int i;

    for ( i = first; i != last; i = (i + 1) % qi_entry_nr )
    {
        memset(&ring()[i], 0, sizeof(ring()[i]));
        ring()[i].q.iec_inv_dsc.lo.type = TYPE_INVAL_IEC;
        ring()[i].q.iec_inv_dsc.lo.iidx = i;
        hw.owned[i] = ring()[i];
    }

    hw.iqh = first;
    hw.iqt = last;
}

static int do_context(void)
{
    return queue_invalidate_context_sync(&iommu, 1, 2, 0, 1);
}

static int do_iotlb(void)
{
    return queue_invalidate_iotlb_sync(&iommu, 1, 0, 0, 1, 0, 0, 0x1000);
}

static int do_iec(void)
{
    return queue_invalidate_iec_sync(&iommu, 1, 0, 0xffff);
}

static const struct {
    const char *name;
    int (*run)(void);
    unsigned int type;
} ops[] = {
    { "context", do_context, TYPE_INVAL_CONTEXT },
    { "IOTLB",   do_iotlb,   TYPE_INVAL_IOTLB },
    { "IEC",     do_iec,     TYPE_INVAL_IEC },
};

#define CHECK(cond, fmt, ...)                                       \
    do {                                                            \
        if ( !(cond) )                                              \
        {                                                           \
            printf("%s: " fmt "\n", test_name, ##__VA_ARGS__);      \
            return false;                                           \
        }                                                           \
    } while ( 0 )

/*
 * The IOMMU ran, at position at, the invalidation of type at slot and then
 * a wait right behind it that writes DONE to this CPU's poll slot.
 */
static bool ran_pair(unsigned int at, unsigned int type, unsigned int slot)
{
    const struct qinval_entry *op = &hw.ran[at].e, *wait = &hw.ran[at + 1].e;
    unsigned int wslot = (slot + 1) % qi_entry_nr;

    CHECK(at + 1 < hw.nr_ran, "ran %u entries, want %u", hw.nr_ran, at + 2);
    CHECK(hw.ran[at].slot == slot && op->q.val.lo % 16 == type,
          "ran type %u at slot %u, want type %u at slot %u",
          (unsigned int)(op->q.val.lo % 16), hw.ran[at].slot, type, slot);
    CHECK(hw.ran[at + 1].slot == wslot &&
          wait->q.inv_wait_dsc.lo.type == TYPE_INVAL_WAIT,
          "ran type %u at slot %u, want a wait at slot %u",
          wait->q.inv_wait_dsc.lo.type, hw.ran[at + 1].slot, wslot);
    CHECK(!wait->q.inv_wait_dsc.lo.iflag && wait->q.inv_wait_dsc.lo.sw &&
          wait->q.inv_wait_dsc.lo.fn &&
          wait->q.inv_wait_dsc.lo.sdata == QINVAL_STAT_DONE &&
          wait->q.inv_wait_dsc.hi.saddr == virt_to_maddr(&per_cpu__poll_slot),
          "wait iflag %u sw %u fn %u sdata %u saddr %#lx",
          wait->q.inv_wait_dsc.lo.iflag, wait->q.inv_wait_dsc.lo.sw,
          wait->q.inv_wait_dsc.lo.fn, wait->q.inv_wait_dsc.lo.sdata,
          (unsigned long)wait->q.inv_wait_dsc.hi.saddr);

    return true;
}

/* The markers hw_queue_markers() queued from first ran in order, intact. */
static bool ran_markers(unsigned int first, unsigned int nr)
{
    unsigned int i;

    for ( i = 0; i < nr; i++ )
    {
        unsigned int slot = (first + i) % qi_entry_nr;
        const struct qinval_entry *e = &hw.ran[i].e;

        CHECK(hw.ran[i].slot == slot &&
              e->q.iec_inv_dsc.lo.type == TYPE_INVAL_IEC &&
              e->q.iec_inv_dsc.lo.iidx == slot,
              "ran slot %u type %u index %u at %u, want the marker for slot "
              "%u", hw.ran[i].slot, e->q.iec_inv_dsc.lo.type,
              e->q.iec_inv_dsc.lo.iidx, i, slot);
    }

    CHECK(!hw.overwritten, "%u entries written over before they ran",
          hw.overwritten);

    return true;
}

static bool test_one_write(void)
{
    unsigned int i;

    for ( i = 0; i < ARRAY_SIZE(ops); i++ )
    {
        unsigned int writes = hw.iqt_writes, at = hw.nr_ran;
        unsigned int slot = iommu.qinval_tail;
        int rc = ops[i].run();

        CHECK(!rc, "%s: rc %d", ops[i].name, rc);
        CHECK(hw.iqt_writes - writes == 1, "%s: %u IQT writes, want 1",
              ops[i].name, hw.iqt_writes - writes);
        CHECK(hw.nr_ran - at == 2, "%s: ran %u entries, want 2",
              ops[i].name, hw.nr_ran - at);
        if ( !ran_pair(at, ops[i].type, slot) )
            return false;
        CHECK(per_cpu__poll_slot == QINVAL_STAT_DONE, "%s: poll slot %u",
              ops[i].name, per_cpu__poll_slot);
        CHECK(iommu.qinval_tail == slot + 2 && hw.iqt == slot + 2,
              "%s: tail %u, IQT %u, want %u", ops[i].name,
              iommu.qinval_tail, hw.iqt, slot + 2);
    }

    CHECK(!hw.overwritten, "%u entries written over", hw.overwritten);

    return true;
}

static bool test_waits_for_hw(void)
{
    unsigned int i;

    hw.eager = false;

    for ( i = 0; i < ARRAY_SIZE(ops); i++ )
    {
        unsigned int at = hw.nr_ran, slot = iommu.qinval_tail;
        int rc = ops[i].run();

        CHECK(!rc, "%s: rc %d", ops[i].name, rc);
        CHECK(hw.nr_ran - at == 2, "%s: returned with %u of 2 entries run",
              ops[i].name, hw.nr_ran - at);
        if ( !ran_pair(at, ops[i].type, slot) )
            return false;
    }

    return true;
}

static bool test_wraps(void)
{
    unsigned int i, n = qi_entry_nr * 3 / 2 + 1;
    unsigned int wraps = 2 * n / qi_entry_nr + 1;

    for ( i = 0; i < n; i++ )
    {
        int rc = ops[i % ARRAY_SIZE(ops)].run();

        CHECK(!rc, "op %u: rc %d", i, rc);
        if ( !ran_pair(2 * i, ops[i % ARRAY_SIZE(ops)].type,
                       2 * i % qi_entry_nr) )
            return false;
    }

    CHECK(!hw.overwritten, "%u entries written over", hw.overwritten);
    CHECK(iommu.qinval_tail == hw.iqt, "tail %u, IQT %u", iommu.qinval_tail,
          hw.iqt);
    CHECK(hw.iqh_reads && hw.iqh_reads <= wraps,
          "%u IQH reads for %u trips round the ring", hw.iqh_reads, wraps);

    return true;
}

static bool test_stale_head(void)
{
    unsigned int nr = qi_entry_nr - 4;
    int rc;

    /*
     * The IOMMU has run up to slot 4, and IQT is 0.  The head in memory is
     * 1, read before the IOMMU ran slots 1 to 3, so it says the ring is full.
     */
    hw_queue_markers(4, 0);
    iommu.qinval_tail = 0;
    iommu.qinval_head = 1;

    rc = do_iec();

    CHECK(!rc, "rc %d", rc);
    if ( !ran_markers(4, nr) || !ran_pair(nr, TYPE_INVAL_IEC, 0) )
        return false;
    CHECK(hw.iqh_reads == 1, "%u IQH reads, want 1", hw.iqh_reads);
    CHECK(!printks, "the ring was reported full");

    return true;
}

static bool test_full_ring(void)
{
    unsigned int nr = qi_entry_nr - 1;
    int rc;

    /* Every slot but 3 is handed to the IOMMU, which runs one per wait. */
    hw.eager = false;
    hw_queue_markers(4, 3);
    iommu.qinval_tail = 3;
    iommu.qinval_head = 4;

    rc = do_iec();

    CHECK(!rc, "rc %d", rc);
    if ( !ran_markers(4, nr) || !ran_pair(nr, TYPE_INVAL_IEC, 3) )
        return false;
    CHECK(hw.iqh_reads >= 2, "%u IQH reads, want 2 or more", hw.iqh_reads);
    CHECK(printks, "the ring was not reported full");

    return true;
}

static bool test_enabled_again(void)
{
    unsigned int i, at;
    int rc;

    for ( i = 0; i < 3; i++ )
        CHECK(!ops[i].run(), "op %u failed", i);

    /* Already enabled, so the queue goes on where it was. */
    rc = enable_qinval(&iommu);
    CHECK(!rc, "enable while enabled: rc %d", rc);
    CHECK(iommu.qinval_tail == 6 && hw.iqt == 6,
          "enable while enabled: tail %u, IQT %u, want 6",
          iommu.qinval_tail, hw.iqt);

    /* Disabled, as disable_qinval() leaves it, and then enabled. */
    hw.gsts &= ~DMA_GSTS_QIES;
    iommu.qinval_head = 5;
    rc = enable_qinval(&iommu);
    CHECK(!rc, "enable: rc %d", rc);
    CHECK(!iommu.qinval_tail && !iommu.qinval_head,
          "tail %u and head %u kept across enable", iommu.qinval_tail,
          iommu.qinval_head);

    at = hw.nr_ran;
    CHECK(!do_context(), "context after enable failed");

    return ran_pair(at, TYPE_INVAL_CONTEXT, 0);
}

static const struct {
    const char *name;
    bool (*run)(void);
} tests[] = {
    { "each invalidation and its wait reach the IOMMU in one IQT write",
      test_one_write },
    { "each invalidation returns only once the IOMMU has run it and its wait",
      test_waits_for_hw },
    { "the queue wraps round the ring, reading IQH about once each trip",
      test_wraps },
    { "a head in memory older than IQH is read again, not taken as full",
      test_stale_head },
    { "a full ring waits for the IOMMU and writes over nothing it holds",
      test_full_ring },
    { "enable_qinval() starts the queue at 0 again, unless still enabled",
      test_enabled_again },
};

int main(void)
{
    unsigned int i, failed = 0;

    for ( i = 0; i < ARRAY_SIZE(tests); i++ )
    {
        int rc;

        free((void *)(uintptr_t)iommu.qinval_maddr);
        memset(&iommu, 0, sizeof(iommu));
        memset(&hw, 0, sizeof(hw));
        iommu.reg = &hw;
        iommu.ecap = 1u << 1;
        iommu_qinval = true;
        hw.eager = true;

        rc = enable_qinval(&iommu);
        assert(!rc);
        assert(qi_entry_nr > PAGE_SIZE / sizeof(struct qinval_entry));
        assert(qi_entry_nr <= MAX_ENTRIES);
        hw.iqh_reads = hw.iqt_writes = 0;
        printks = relaxes = 0;

        /* Named first, so that a fault shows which test it was. */
        test_name = tests[i].name;
        printf("%s\n", test_name);
        fflush(stdout);

        if ( !tests[i].run() )
            failed++;
    }

    printf("%s\n", failed ? "FAIL" : "PASS");

    return failed != 0;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
