/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Reads which CPUs and which memory belong to each NUMA node from the ACPI
 * SRAT, and the distances between the nodes from the SLIT.
 */

#ifdef __XEN__
#include <xen/acpi.h>
#include <xen/init.h>
#include <xen/lib.h>
#include <xen/mm.h>
#include <xen/numa.h>
#endif /* __XEN__ */

/* The proximity domain of each node, in the order the SRAT names them. */
static unsigned int __ro_after_init node_pxm[MAX_NUMNODES];
static unsigned int __ro_after_init nr_nodes;

/* Entries are 0 where the SLIT gives no distance. */
static uint8_t __ro_after_init node_distances[MAX_NUMNODES][MAX_NUMNODES];

/*
 * The SRAT names CPUs by their ACPI processor UID. The MADT, which gives them
 * their Xen CPU number, is read later.
 */
static struct {
    uint32_t uid;
    nodeid_t node;
} uid_node[NR_CPUS] __initdata;
static unsigned int __initdata nr_uids;

nodeid_t pxm_to_node(unsigned int pxm)
{
    unsigned int node;

    for ( node = 0; node < nr_nodes; node++ )
        if ( node_pxm[node] == pxm )
            return node;

    return NUMA_NO_NODE;
}

unsigned int numa_node_to_arch_nid(nodeid_t n)
{
    return n < nr_nodes ? node_pxm[n] : 0;
}

static nodeid_t __init setup_node(unsigned int pxm)
{
    nodeid_t node = pxm_to_node(pxm);

    BUILD_BUG_ON(MAX_NUMNODES >= NUMA_NO_NODE);

    if ( node != NUMA_NO_NODE )
        return node;

    if ( nr_nodes >= ARRAY_SIZE(node_pxm) )
    {
        printk(XENLOG_ERR "SRAT: Too many proximity domains (%#x)\n", pxm);
        return NUMA_NO_NODE;
    }

    node_pxm[nr_nodes] = pxm;

    return nr_nodes++;
}

void __init numa_fw_bad(void)
{
    printk(XENLOG_ERR "SRAT: SRAT not used.\n");
    acpi_numa = -1;
    nr_nodes = 0;
    nr_uids = 0;
}

void __init
acpi_numa_gicc_affinity_init(const struct acpi_srat_gicc_affinity *pa)
{
    nodeid_t node;

    if ( numa_disabled() )
        return;

    if ( pa->header.length < sizeof(*pa) )
    {
        numa_fw_bad();
        return;
    }

    if ( !(pa->flags & ACPI_SRAT_GICC_ENABLED) )
        return;

    if ( nr_uids >= ARRAY_SIZE(uid_node) )
    {
        printk_once(XENLOG_WARNING
                    "SRAT: NR_CPUS limit of %u reached, other CPUs ignored\n",
                    NR_CPUS);
        return;
    }

    node = setup_node(pa->proximity_domain);
    if ( node == NUMA_NO_NODE )
    {
        numa_fw_bad();
        return;
    }

    uid_node[nr_uids].uid = pa->acpi_processor_uid;
    uid_node[nr_uids].node = node;
    nr_uids++;

    numa_set_processor_nodes_parsed(node);
    acpi_numa = 1;
}

void __init acpi_numa_map_cpu(unsigned int cpu, uint32_t uid)
{
    nodeid_t node = 0;
    unsigned int i;

    for ( i = 0; i < nr_uids; i++ )
        if ( uid_node[i].uid == uid )
            node = uid_node[i].node;

    numa_set_node(cpu, node);
}

/*
 * Reduce a range to the RAM inside it, as an address outside RAM may have no
 * PDX. Return false if the range holds no RAM.
 *
 * The least aligned start of a node sets the size of memnodemap[], so the
 * start is rounded down. PDX compression never splits 1 << MAX_ORDER pages, so
 * an address rounded down to that size still has a PDX.
 */
static bool __init reduce_to_ram(paddr_t *start, paddr_t *end)
{
    paddr_t first = *end, last = *start, ram_start, ram_end;
    unsigned int i;

    for ( i = 0; !arch_get_ram_range(i, &ram_start, &ram_end); i++ )
    {
        ram_start = max(ram_start, *start);
        ram_end = min(ram_end, *end);
        if ( ram_start >= ram_end )
            continue;

        first = min(first, ram_start);
        last = max(last, ram_end);
    }

    if ( first >= last )
        return false;

    *start = max(*start, ROUNDDOWN(first, (paddr_t)PAGE_SIZE << MAX_ORDER));
    *end = last;

    return true;
}

void __init
acpi_numa_memory_affinity_init(const struct acpi_srat_mem_affinity *ma)
{
    paddr_t start = ma->base_address, end = start + ma->length;
    nodeid_t node;

    /* The CPUs are read first, and a SRAT without any is not used. */
    if ( arch_numa_unavailable() )
        return;

    if ( ma->header.length < sizeof(*ma) )
    {
        numa_fw_bad();
        return;
    }

    if ( !(ma->flags & ACPI_SRAT_MEM_ENABLED) )
        return;

    if ( end < start || !numa_memblks_available() )
    {
        numa_fw_bad();
        return;
    }

    if ( !reduce_to_ram(&start, &end) )
        return;

    node = setup_node(ma->proximity_domain);
    if ( node == NUMA_NO_NODE )
    {
        numa_fw_bad();
        return;
    }

    /*
     * Xen on Arm has no memory hotplug. RAM that is present at boot needs a
     * node, even if the firmware marks it as hot-pluggable.
     */
    numa_fw_nid_name = "PXM";
    if ( !numa_update_node_memblks(node, ma->proximity_domain, start,
                                   end - start, false) )
        numa_fw_bad();
}

void __init acpi_numa_slit_init(struct acpi_table_slit *slit)
{
    const size_t hdr_size = offsetof(struct acpi_table_slit, entry);
    const uint8_t *entry = slit->entry;
    uint64_t count, i, j;
    unsigned int a, b, pa, pb;

    if ( slit->header.length < hdr_size )
        goto bad;

    count = slit->locality_count;
    if ( count > slit->header.length ||
         count * count > slit->header.length - hdr_size )
        goto bad;

    for ( i = 0; i < count; i++ )
        for ( j = 0; j < count; j++ )
            if ( i == j ? entry[count * i + j] != 10
                        : entry[count * i + j] <= 10 )
                goto bad;

    for ( a = 0; a < nr_nodes; a++ )
        for ( b = 0; b < nr_nodes; b++ )
        {
            pa = node_pxm[a];
            pb = node_pxm[b];
            if ( pa < count && pb < count )
                node_distances[a][b] = entry[count * pa + pb];
        }

    return;

 bad:
    printk(XENLOG_INFO "ACPI: SLIT table looks invalid. Not used.\n");
}

void __init acpi_numa_arch_fixup(void) {}

uint8_t __node_distance(nodeid_t a, nodeid_t b)
{
    if ( node_distances[a][b] )
        return node_distances[a][b];

    return a == b ? 10 : 20;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
