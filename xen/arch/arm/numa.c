/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * NUMA setup for Arm. The nodes come from the ACPI SRAT, so a host that boots
 * with a device tree has a single node.
 */

#ifdef __XEN__
#include <xen/acpi.h>
#include <xen/bootinfo.h>
#include <xen/init.h>
#include <xen/lib.h>
#include <xen/mm.h>
#include <xen/numa.h>
#include <xen/pfn.h>

#include <asm/setup.h>
#endif /* __XEN__ */

int8_t __ro_after_init acpi_numa;

int __init arch_numa_setup(const char *opt)
{
    return -EINVAL;
}

bool arch_numa_disabled(void)
{
    return acpi_numa < 0;
}

bool __init arch_numa_unavailable(void)
{
    return acpi_numa <= 0;
}

int __init arch_get_ram_range(unsigned int idx, paddr_t *start, paddr_t *end)
{
    const struct membanks *mem = bootinfo_get_mem();

    if ( idx >= mem->nr_banks )
        return -ENOENT;

    *start = mem->bank[idx].start;
    *end = *start + mem->bank[idx].size;

    return 0;
}

/*
 * The common code accepts RAM that lies between two blocks of the same node.
 * No block covers it, so memnodemap[] may have no node for it, and freeing it
 * to the heap would then index the per-node arrays with NUMA_NO_NODE.
 */
static bool __init memblks_cover_ram(void)
{
    paddr_t pos, ram_end, start, end;
    unsigned int i, j;
    nodeid_t nid;

    for ( i = 0; !arch_get_ram_range(i, &pos, &ram_end); i++ )
    {
        /* The blocks are sorted by their start. */
        for ( j = 0; numa_get_memblk(j, &start, &end, &nid); j++ )
            if ( start <= pos && pos < end )
                pos = end;

        if ( pos < ram_end )
        {
            printk(XENLOG_ERR
                   "NUMA: No node for RAM range: [%"PRIpaddr", %"PRIpaddr"]\n",
                   pos, ram_end - 1);
            return false;
        }
    }

    return true;
}

void __init numa_init(void)
{
    paddr_t ram_start = INVALID_PADDR, ram_end = 0, start, end;
    unsigned int i;

    if ( !numa_off )
        acpi_numa_init();

    if ( !arch_numa_unavailable() && !memblks_cover_ram() )
        numa_fw_bad();

    for ( i = 0; !arch_get_ram_range(i, &start, &end); i++ )
    {
        ram_start = min(ram_start, start);
        ram_end = max(ram_end, end);
    }

    numa_initmem_init(PFN_UP(ram_start), PFN_DOWN(ram_end));
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
