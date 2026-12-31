#ifndef __ARM_SETUP_H_
#define __ARM_SETUP_H_

#include <public/version.h>
#include <asm/p2m.h>
#include <xen/bootinfo.h>
#include <xen/device_tree.h>

#if defined(CONFIG_MMU)
# include <asm/mmu/setup.h>
#elif !defined(CONFIG_MPU)
# error "Unknown memory management layout"
#endif

#define MAX_FDT_SIZE SZ_2M

struct map_range_data
{
    struct domain *d;
    p2m_type_t p2mt;
    /* Set if mapping of the memory ranges must be skipped. */
    bool skip_mapping;
    /* Rangeset to store IRQs and IOMEM for overlay nodes. */
    struct rangeset *iomem_ranges;
    struct rangeset *irq_ranges;
};

extern domid_t max_init_domid;

void copy_from_paddr(void *dst, paddr_t paddr, unsigned long len);

size_t estimate_efi_size(unsigned int mem_nr_banks);

void acpi_create_efi_system_table(struct domain *d,
                                  struct membank tbl_add[]);

void acpi_create_efi_mmap_table(struct domain *d,
                                const struct membanks *mem,
                                struct membank tbl_add[]);

int acpi_make_efi_nodes(void *fdt, struct membank tbl_add[]);

void create_dom0(void);

void discard_initial_modules(void);

void init_pdx(void);
void setup_mm(void);

#ifdef CONFIG_NUMA
void numa_init(void);
#else
static inline void numa_init(void) {}
#endif

extern uint32_t hyp_traps_vector[];
void init_traps(void);

int handle_device(struct domain *d, struct dt_device_node *dev, p2m_type_t p2mt,
                  struct rangeset *iomem_ranges, struct rangeset *irq_ranges);

int map_device_irqs_to_domain(struct domain *d, struct dt_device_node *dev,
                              bool need_mapping, struct rangeset *irq_ranges);

int map_irq_to_domain(struct domain *d, unsigned int irq,
                      bool need_mapping, const char *devname);

int map_range_to_domain(const struct dt_device_node *dev, uint32_t flags,
                        uint64_t addr, uint64_t len, void *data);

/*
 * GICv2m MSI frames.  Declared here rather than in asm/gic.h because these
 * are hardware-domain construction helpers -- the same kind of thing as
 * handle_device() above -- and not part of the GIC driver interface.
 */
#ifdef CONFIG_GICV2M
int gicv2m_hwdom_setup(struct domain *d, const struct dt_device_node *gic,
                       p2m_type_t p2mt);
int gicv2m_hwdom_dt_nodes(const struct domain *d,
                          const struct dt_device_node *gic, void *fdt);
#else
static inline int gicv2m_hwdom_setup(struct domain *d,
                                     const struct dt_device_node *gic,
                                     p2m_type_t p2mt)
{
    return 0;
}

static inline int gicv2m_hwdom_dt_nodes(const struct domain *d,
                                        const struct dt_device_node *gic,
                                        void *fdt)
{
    return 0;
}
#endif /* CONFIG_GICV2M */

/*
 * The same for a hardware domain described by ACPI: the frames are copied from
 * the host's MADT into the domain's.  Nothing else is needed there, because
 * the generic ACPI path already routes every SPI and permits the MMIO.
 */
#if defined(CONFIG_GICV2M) && defined(CONFIG_ACPI)
unsigned long gicv2m_get_hwdom_madt_size(void);
unsigned long gicv2m_make_hwdom_madt(const struct domain *d, void *base);
#else
static inline unsigned long gicv2m_get_hwdom_madt_size(void)
{
    return 0;
}

static inline unsigned long gicv2m_make_hwdom_madt(const struct domain *d,
                                                   void *base)
{
    return 0;
}
#endif

extern const char __init_data_begin[], __bss_start[], __bss_end[];

struct init_info
{
    /* Pointer to the stack, used by head.S when entering in C */
    unsigned char *stack;
    /* Logical CPU ID, used by start_secondary */
    unsigned int cpuid;
};

paddr_t consider_modules(paddr_t s, paddr_t e, uint32_t size, paddr_t align,
                         int first_mod);

/* Modify some mappings after the init is done */
void modify_after_init_mappings(void);

#endif
/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
