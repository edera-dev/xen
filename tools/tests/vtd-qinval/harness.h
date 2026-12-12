/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for the VT-d invalidation queue, built from qinval.c's queue
 * functions and the descriptor layout in iommu.h.  The registers are a
 * fake IOMMU in the test, which runs the descriptors it is given and
 * writes a wait descriptor's status where the descriptor says.
 */

#ifndef TEST_HARNESS_H
#define TEST_HARNESS_H

#include <assert.h>
#include <errno.h>
#include <inttypes.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <xen-tools/common-macros.h>

#define cf_check
#define __read_mostly

#define ASSERT(p) assert(p)

#define ACCESS_ONCE(x) (*(volatile typeof(x) *)&(x))
#define barrier()      __asm__ __volatile__ ( "" ::: "memory" )

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint64_t paddr_t;
typedef int64_t s_time_t;

#define PAGE_SHIFT    12
#define PAGE_SHIFT_4K 12
#define PAGE_SIZE     (1UL << PAGE_SHIFT)
#define PAGE_MASK     (~(paddr_t)(PAGE_SIZE - 1))
#define PFN_DOWN(x)   ((x) >> PAGE_SHIFT)

#define CONFIG_NR_CPUS 256

/* One CPU, so a per-CPU variable is a plain one. */
#define DEFINE_PER_CPU(type, name) type per_cpu__##name
#define this_cpu(name)             per_cpu__##name

#define MILLISECS(ms) ((s_time_t)((ms) * 1000000ULL))
s_time_t NOW(void);

#define XENLOG_ERR     ""
#define XENLOG_WARNING ""
#define XENLOG_INFO    ""
#define VTDPREFIX      "[VT-D]"

void __attribute__((format(printf, 1, 2))) printk(const char *fmt, ...);
#define printk_once(...)        printk(__VA_ARGS__)
#define dprintk(lvl, fmt, ...)  printk(lvl fmt, ##__VA_ARGS__)

/* The fake IOMMU runs a step of the queue each time the CPU waits. */
void cpu_relax(void);

typedef struct {
    bool held;
} spinlock_t;

#define spin_lock_irqsave(l, f) \
    do { (f) = 0; assert(!(l)->held); (l)->held = true; } while ( 0 )
#define spin_unlock_irqrestore(l, f) \
    do { (void)(f); assert((l)->held); (l)->held = false; } while ( 0 )
#define spin_is_locked(l) ((l)->held)

/* The machine address of the ring is its address in the test. */
#define map_vtd_domain_page(maddr)  ((void *)(uintptr_t)(maddr))
#define unmap_vtd_domain_page(va)   ((void)(va))
#define virt_to_maddr(va)           ((paddr_t)(uintptr_t)(va))

paddr_t alloc_pgtable_maddr(unsigned long npages, unsigned int node);
unsigned int num_present_cpus(void);

static inline unsigned int get_order_from_bytes(unsigned long size)
{
    unsigned int order = 0;

    while ( (PAGE_SIZE << order) < size )
        order++;

    return order;
}

#include "qinval_defs.h"
#include "qinval_entry.h"

/* As xen/drivers/passthrough/vtd/iommu.h defines them. */
#define DMAR_CAP_REG  0x08
#define DMAR_GCMD_REG 0x18
#define DMAR_GSTS_REG 0x1c
#define DMAR_IQH_REG  0x80
#define DMAR_IQT_REG  0x88
#define DMAR_IQA_REG  0x90
#define DMA_GCMD_QIE  (1u << 26)
#define DMA_GSTS_QIES (1u << 26)
#define ecap_queued_inval(e) (((e) >> 1) & 1)

uint32_t dmar_readl(void *reg, unsigned int offset);
uint64_t dmar_readq(void *reg, unsigned int offset);
void dmar_writel(void *reg, unsigned int offset, uint32_t val);
void dmar_writeq(void *reg, unsigned int offset, uint64_t val);

/* The fake IOMMU sets its status as soon as the command is written. */
#define IOMMU_WAIT_OP(iommu, offset, op, cond, sts) \
    do { (sts) = op((iommu)->reg, offset); assert(cond); } while ( 0 )

/* The parts of struct vtd_iommu that qinval.c uses. */
struct vtd_iommu {
    void *reg;
    unsigned int index;
    unsigned int node;
    uint64_t ecap;
    uint64_t qinval_maddr;
    unsigned int qinval_tail;
    unsigned int qinval_head;
    spinlock_t register_lock;
    struct {
        int (*context)(void);
        int (*iotlb)(void);
    } flush;
};

extern bool iommu_qinval;
extern unsigned int iommu_dev_iotlb_timeout;

int flush_context_qi(void);
int flush_iotlb_qi(void);

/* The functions taken from qinval.c, with static dropped. */
extern unsigned int qi_pg_order;
extern unsigned int qi_entry_nr;
extern uint32_t per_cpu__poll_slot;

void print_qi_regs(const struct vtd_iommu *iommu);
unsigned int qinval_next_index(struct vtd_iommu *iommu);
void qinval_update_qtail(struct vtd_iommu *iommu, unsigned int index);
struct qinval_entry *qi_map_entry(const struct vtd_iommu *iommu,
                                  unsigned int index);
void qinval_submit_wait(struct vtd_iommu *iommu, unsigned int index);
int __must_check queue_invalidate_context_sync(struct vtd_iommu *iommu,
                                               u16 did, u16 source_id,
                                               u8 function_mask, u8 granu);
int __must_check queue_invalidate_iotlb_sync(struct vtd_iommu *iommu,
                                             u8 granu, u8 dr, u8 dw,
                                             u16 did, u8 am, u8 ih,
                                             u64 addr);
int __must_check qinval_wait(struct vtd_iommu *iommu, bool flush_dev_iotlb);
int __must_check invalidate_sync(struct vtd_iommu *iommu);
int __must_check queue_invalidate_iec_sync(struct vtd_iommu *iommu,
                                           u8 granu, u8 im, u16 iidx);
int enable_qinval(struct vtd_iommu *iommu);

#endif

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
