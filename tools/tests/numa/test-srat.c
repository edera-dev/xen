/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for the NUMA nodes that Xen on Arm takes from the SRAT and SLIT.
 */

#include <stddef.h>
#include <sys/wait.h>
#include <unistd.h>

#define CONFIG_ARM
#include "wrapped-xen-numa.h"

/* What the headers under acpi/ need, as in libxl_arm_acpi.c. */
typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
#define ACPI_MACHINE_WIDTH 64
#define COMPILER_DEPENDENT_INT64 int64_t
#define COMPILER_DEPENDENT_UINT64 uint64_t
#include <acpi/actypes.h>
#include <acpi/acconfig.h>
#include <acpi/actbl.h>
#include <acpi/acmacros.h>

#define INVALID_PADDR (~(paddr_t)0)
#define PREFIX ""
#define XENLOG_ERR ""
#define cf_check
#define printk_once printk

/* The RAM of a c8g.metal-48xl. */
static const struct membanks {
    unsigned int nr_banks;
    struct {
        paddr_t start, size;
    } bank[6];
} ram = {
    .nr_banks = 6,
    .bank = {
        { 0x10000500000ULL, 0x14910000 },
        { 0x10014e20000ULL, 0x7000 },
        { 0x10014e2c000ULL, 0x5604000 },
        { 0x1001a810000ULL, 0x3a0000 },
        { 0x1001aff0000ULL, 0x2fe5010000ULL },
        { 0x50000400000ULL, 0x2fffc00000ULL },
    },
};

static const struct membanks *bootinfo_get_mem(void)
{
    return &ram;
}

/*
 * With PDX compression, only an address in a GiB with RAM is sure to have a
 * PDX. The ranges in the SRAT are much larger than the RAM in them, so srat.c
 * has to reduce them before they get here. Check that it does, as the wrapper's
 * paddr_to_pdx() takes any address.
 */
#undef paddr_to_pdx
static unsigned long paddr_to_pdx(paddr_t pa)
{
    bool has_pdx = false;
    unsigned int i;

    for ( i = 0; i < ram.nr_banks; i++ )
        if ( pa >= ROUNDDOWN(ram.bank[i].start, GB(1)) &&
             pa < ram.bank[i].start + ram.bank[i].size )
            has_pdx = true;

    assert(has_pdx);

    return pa >> PAGE_SHIFT;
}

/* From xen/acpi.h, asm/acpi.h and asm/numa.h. */
extern int8_t acpi_numa;
unsigned int numa_node_to_arch_nid(nodeid_t n);
typedef int (*acpi_table_handler)(struct acpi_table_header *table);
typedef int (*acpi_table_entry_handler)(struct acpi_subtable_header *header,
                                        const unsigned long end);
typedef acpi_table_entry_handler acpi_madt_entry_handler;
int acpi_table_parse(const char *id, acpi_table_handler handler);
int acpi_table_parse_entries(const char *id, unsigned long table_size,
                             int entry_id, acpi_table_entry_handler handler,
                             unsigned int max_entries);

#include "../../xen/common/numa.c"
#include "../../xen/arch/arm/acpi/srat.c"
#include "../../xen/drivers/acpi/numa.c"
#include "../../xen/arch/arm/numa.c"

enum kind {
    GOOD,
    DISABLED,
    HOTPLUG,
    SHORT,   /* The entry's length is a byte too small. */
    CUT_OFF, /* The table ends a byte before the entry does. */
};

static const struct test {
    const char *name;

    /* The CPUs and memory ranges in the SRAT, and their proximity domains. */
    struct {
        unsigned int pxm;
        enum kind kind;
    } cpu[2];
    struct {
        unsigned int pxm, start_gib, end_gib;
        enum kind kind;
    } range[4];

    /* The SLIT. Its length is always that of one with 3 localities. */
    struct {
        unsigned int localities;
        uint8_t entry[16];
    } slit;

    /* The last node has the last bank of RAM. */
    unsigned int expected_nr_nodes;
    /* The distances from node 0 to 1, and from 1 to 0. */
    uint8_t expected_distance[2];
} tests[] = {
    {
        .name = "a c8g.metal-48xl",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
        },
        .expected_nr_nodes = 2,
        .expected_distance = { 20, 20 },
    },
    {
        .name = "domains that are not numbered like the nodes",
        .cpu = { { .pxm = 2 }, { .pxm = 0 } },
        .range = {
            { .pxm = 0, .start_gib = 5120, .end_gib = 8192 },
            { .pxm = 2, .start_gib = 0, .end_gib = 4096 },
        },
        .slit = {
            .localities = 3,
            .entry = {
                10, 21, 22,
                23, 10, 24,
                25, 26, 10,
            },
        },
        .expected_nr_nodes = 2,
        .expected_distance = { 25, 22 },
    },
    {
        .name = "a node without RAM, and one without CPUs",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 4096, .end_gib = 5120 },
            { .pxm = 2, .start_gib = 5120, .end_gib = 8192 },
        },
        .expected_nr_nodes = 3,
        .expected_distance = { 20, 20 },
    },
    {
        .name = "a disabled range, and a hot-pluggable one",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 1, .start_gib = 1024, .end_gib = 4096, .kind = DISABLED },
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 5200 },
            { .pxm = 1, .start_gib = 5200, .end_gib = 8192, .kind = HOTPLUG },
        },
        .expected_nr_nodes = 2,
        .expected_distance = { 20, 20 },
    },

    /* A SLIT that is not usable only costs the distances. */
    {
        .name = "a SLIT that is not valid",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
        },
        .slit = {
            .localities = 3,
            .entry = {
                10, 40, 40,
                40, 40, 40,
                40, 40, 10,
            },
        },
        .expected_nr_nodes = 2,
        .expected_distance = { 20, 20 },
    },
    {
        .name = "a SLIT that lacks a domain",
        .cpu = { { .pxm = 0 }, { .pxm = 5 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 5, .start_gib = 5120, .end_gib = 8192 },
        },
        .slit = {
            .localities = 3,
            .entry = {
                10, 40, 40,
                40, 10, 40,
                40, 40, 10,
            },
        },
        .expected_nr_nodes = 2,
        .expected_distance = { 20, 20 },
    },
    {
        .name = "a SLIT that is too short",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
        },
        .slit = {
            .localities = 4,
            .entry = {
                10, 40, 40, 40,
                40, 10, 40, 40,
                40, 40, 10, 40,
                40, 40, 40, 10,
            },
        },
        .expected_nr_nodes = 2,
        .expected_distance = { 20, 20 },
    },

    /* With a SRAT that is not usable, the host has a single node. */
    {
        .name = "CPUs that are all disabled",
        .cpu = {
            { .pxm = 0, .kind = DISABLED },
            { .pxm = 1, .kind = DISABLED },
        },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "a CPU entry that is too short",
        .cpu = { { .pxm = 0, .kind = SHORT }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "a CPU entry that the table cuts off",
        .cpu = { { .pxm = 0 }, { .pxm = 1, .kind = CUT_OFF } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "a range that is too short",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192, .kind = SHORT },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "a range that the table cuts off",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192, .kind = CUT_OFF },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "a range that wraps around",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
            { .pxm = 1, .start_gib = 8192, .end_gib = 0 },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "RAM outside every range",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5122, .end_gib = 8192 },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "RAM between two ranges of a node",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 5200 },
            { .pxm = 1, .start_gib = 5250, .end_gib = 8192 },
        },
        .expected_nr_nodes = 1,
    },
    {
        .name = "RAM on two nodes",
        .cpu = { { .pxm = 0 }, { .pxm = 1 } },
        .range = {
            { .pxm = 0, .start_gib = 1024, .end_gib = 4096 },
            { .pxm = 1, .start_gib = 5120, .end_gib = 8192 },
            { .pxm = 0, .start_gib = 5200, .end_gib = 5250 },
        },
        .expected_nr_nodes = 1,
    },
};

static const struct test *test;

/* The UID of each CPU, in the order of the SRAT. */
static const uint32_t uids[] = { 7, 3 };

static int parse_cpu(unsigned int i, acpi_table_entry_handler handler)
{
    enum kind kind = test->cpu[i].kind;
    struct acpi_srat_gicc_affinity cpu = {
        .header.type = ACPI_SRAT_TYPE_GICC_AFFINITY,
        .header.length = sizeof(cpu) - (kind == SHORT),
        .proximity_domain = test->cpu[i].pxm,
        .acpi_processor_uid = uids[i],
        .flags = kind == DISABLED ? 0 : ACPI_SRAT_GICC_ENABLED,
    };

    return handler(&cpu.header, (unsigned long)(&cpu + 1) - (kind == CUT_OFF));
}

static int parse_range(unsigned int i, acpi_table_entry_handler handler)
{
    enum kind kind = test->range[i].kind;
    paddr_t start = test->range[i].start_gib * GB(1);
    struct acpi_srat_mem_affinity mem = {
        .header.type = ACPI_SRAT_TYPE_MEMORY_AFFINITY,
        .header.length = sizeof(mem) - (kind == SHORT),
        .proximity_domain = test->range[i].pxm,
        .base_address = start,
        .length = test->range[i].end_gib * GB(1) - start,
        .flags = (kind == DISABLED ? 0 : ACPI_SRAT_MEM_ENABLED) |
                 (kind == HOTPLUG ? ACPI_SRAT_MEM_HOT_PLUGGABLE : 0),
    };

    return handler(&mem.header, (unsigned long)(&mem + 1) - (kind == CUT_OFF));
}

/* These two stand in for drivers/acpi/tables.c. */
int acpi_table_parse_entries(const char *id, unsigned long table_size,
                             int entry_id, acpi_table_entry_handler handler,
                             unsigned int max_entries)
{
    bool cpus = entry_id == ACPI_SRAT_TYPE_GICC_AFFINITY;
    unsigned int i, nr = cpus ? ARRAY_SIZE(test->cpu) : ARRAY_SIZE(test->range);

    for ( i = 0; i < nr; i++ )
        if ( cpus ? parse_cpu(i, handler) : parse_range(i, handler) )
            return -EINVAL;

    return nr;
}

/* Only the header of the SRAT is read here, so the SLIT does for both. */
int acpi_table_parse(const char *id, acpi_table_handler handler)
{
    static struct {
        struct acpi_table_slit slit;
        uint8_t entries[15];
    } __attribute__((__packed__)) table;
    const size_t hdr_size = offsetof(struct acpi_table_slit, entry);

    table.slit.header.length = hdr_size + 3 * 3;
    table.slit.locality_count = test->slit.localities;
    memcpy((void *)&table + hdr_size, test->slit.entry,
           sizeof(test->slit.entry));

    return handler(&table.slit.header);
}

/* common/numa.c has the real one in a part that only Xen builds. */
void numa_initmem_init(unsigned long start_pfn, unsigned long end_pfn)
{
    numa_process_nodes((paddr_t)start_pfn << PAGE_SHIFT,
                       (paddr_t)end_pfn << PAGE_SHIFT);
}

static void run_test(void)
{
    unsigned int i;

    numa_init();

    /* The MADT may list the CPUs in another order than the SRAT. */
    acpi_numa_map_cpu(0, uids[1]);
    acpi_numa_map_cpu(1, uids[0]);

    assert(arch_numa_unavailable() == (test->expected_nr_nodes == 1));
    assert(cpu_to_node(0) == (test->expected_nr_nodes == 1 ? 0 : 1));
    assert(cpu_to_node(1) == 0);
    if ( test->expected_nr_nodes == 1 )
        return;

    /* A node must be online even if it has no RAM, or no CPUs. */
    for ( i = 0; i < MAX_NUMNODES; i++ )
        assert(!!test_bit(i, node_online_map.bits) ==
               (i < test->expected_nr_nodes));

    for ( i = 0; i < ram.nr_banks; i++ )
    {
        paddr_t start = ram.bank[i].start, end = start + ram.bank[i].size;
        nodeid_t node = i == ram.nr_banks - 1 ? test->expected_nr_nodes - 1 : 0;

        assert(mfn_to_nid(PFN_DOWN(start)) == node);
        assert(mfn_to_nid(PFN_DOWN(end - 1)) == node);
    }

    /* At most an entry per GiB, although the RAM starts inside one. */
    assert(memnodemapsize <= 5120 + 192);

    assert(__node_distance(0, 1) == test->expected_distance[0]);
    assert(__node_distance(1, 0) == test->expected_distance[1]);
}

int main(void)
{
    int status, rc = EXIT_SUCCESS;

    setlinebuf(stdout);

    for ( test = tests; test < &tests[ARRAY_SIZE(tests)]; test++ )
    {
        printf("%s\n", test->name);

        /* Each test needs the static variables as they are at boot. */
        if ( !fork() )
        {
            run_test();
            exit(EXIT_SUCCESS);
        }

        if ( wait(&status) < 0 || status )
        {
            printf("FAIL: %s\n", test->name);
            rc = EXIT_FAILURE;
        }
        else
            printf("PASS: %s\n", test->name);
    }

    return rc;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
