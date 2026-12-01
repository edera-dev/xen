/*
 *  efi-dom0.c - Domain0 EFI Boot Support
 *
 *  Copyright (C) 2016 Shannon Zhao <shannon.zhao@linaro.org>
 *
 * ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License as published by
 *  the Free Software Foundation; either version 2 of the License, or
 *  (at your option) any later version.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; If not, see <http://www.gnu.org/licenses/>.
 *
 * ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~
 */

#include "efi.h"
#include <xen/sched.h>
#include <xen/pfn.h>
#include <xen/libfdt/libfdt.h>
#include <asm/setup.h>
#include <asm/acpi.h>
#include "../../../common/decompress.h"
#define XZ_EXTERN static
#include "../../../common/xz/crc32.c"

/* Constant to indicate "Xen" in unicode u16 format */
static const CHAR16 xen_efi_fw_vendor[] = {0x0058, 0x0065, 0x006E, 0x0000};

/*
 * Linux uses this table to record memory it needs to stay reserved across a
 * kexec.  Its EFI stub installs it, but a hardware domain is loaded by Xen
 * rather than by that stub, so without this nothing provides it.
 *
 * The GICv3 ITS driver is the one that notices: gic_reserve_range() calls
 * efi_mem_reserve_persistent() whenever EFI_CONFIG_TABLES is set, which it is,
 * because Xen hands the hardware domain an EFI system table for the ACPI RSDP.
 * With no memreserve table every such call fails, and the driver warns once for
 * the LPI property table and once per CPU for the LPI pending tables.
 */
#define LINUX_EFI_MEMRESERVE_TABLE_GUID \
    { 0x888eb0c6, 0x8ede, 0x4ff5, {0xa8, 0xf0, 0x9a, 0xee, 0x5c, 0xb9, 0x77, 0xc2} }

struct linux_efi_memreserve {
    int32_t size;           /* Number of entries the array can hold */
    int32_t count;          /* Entries used; an atomic_t on the Linux side */
    uint64_t next;          /* PA of the next instance, 0 to end the list */
    struct {
        uint64_t base;
        uint64_t size;
    } entry[];
};

/* Match the single page Linux's own stub allocates for this. */
#define EFI_MEMRESERVE_SIZE     PAGE_SIZE
#define EFI_MEMRESERVE_ENTRIES                                            \
    ((EFI_MEMRESERVE_SIZE - sizeof(struct linux_efi_memreserve)) /        \
     sizeof(((const struct linux_efi_memreserve *)NULL)->entry[0]))

/* ACPI 2.0 RSDP, the Linux memreserve table above, and SMBIOS3 if usable. */
#define EFI_NR_CONFIG_TABLES    3

static bool __init in_banks(const struct membanks *banks, paddr_t addr)
{
    unsigned int i;

    for ( i = 0; i < banks->nr_banks; i++ )
        if ( addr >= banks->bank[i].start &&
             addr < banks->bank[i].start + banks->bank[i].size )
            return true;

    return false;
}

/*
 * dom0 maps the SMBIOS3 tables on demand, like other MMIO.  An entry point
 * in RAM lies in memory that Xen has reclaimed.
 */
static bool __init smbios3_usable(void)
{
    return efi.smbios3 != EFI_INVALID_TABLE_ADDR &&
           !in_banks(bootinfo_get_mem(), efi.smbios3);
}

size_t __init estimate_efi_size(unsigned int mem_nr_banks)
{
    size_t size;
    size_t est_size = sizeof(EFI_SYSTEM_TABLE);
    size_t ect_size = sizeof(EFI_CONFIGURATION_TABLE);
    size_t emd_size = sizeof(EFI_MEMORY_DESCRIPTOR);
    size_t fw_vendor_size = sizeof(xen_efi_fw_vendor);
    unsigned int acpi_mem_nr_banks = 0;

    if ( !acpi_disabled )
        acpi_mem_nr_banks = bootinfo_get_acpi()->nr_banks;

    size = ROUNDUP(est_size + ect_size * EFI_NR_CONFIG_TABLES + fw_vendor_size,
                   8);
    size += ROUNDUP(EFI_MEMRESERVE_SIZE, 8);
    /* plus 1 for new created tables */
    size += ROUNDUP(emd_size * (mem_nr_banks + acpi_mem_nr_banks + 1), 8);
    /* plus 1 for the SMBIOS3 entry point */
    size += ROUNDUP(emd_size, 8);

    return size;
}

void __init acpi_create_efi_system_table(struct domain *d,
                                         struct membank tbl_add[])
{
    u64 table_addr, table_size, offset = 0;
    u8 *base_ptr;
    EFI_CONFIGURATION_TABLE *efi_conf_tbl;
    EFI_SYSTEM_TABLE *efi_sys_tbl;
    struct linux_efi_memreserve *memreserve;

    table_addr = d->arch.efi_acpi_gpa
                 + acpi_get_table_offset(tbl_add, TBL_EFIT);
    table_size = sizeof(EFI_SYSTEM_TABLE)
                 + sizeof(EFI_CONFIGURATION_TABLE) * EFI_NR_CONFIG_TABLES
                 + sizeof(xen_efi_fw_vendor);
    base_ptr = d->arch.efi_acpi_table
               + acpi_get_table_offset(tbl_add, TBL_EFIT);
    efi_sys_tbl = (EFI_SYSTEM_TABLE *)base_ptr;

    efi_sys_tbl->Hdr.Signature = EFI_SYSTEM_TABLE_SIGNATURE;
    /* Specify the revision as 2.5 */
    efi_sys_tbl->Hdr.Revision = (2 << 16 | 50);
    efi_sys_tbl->Hdr.HeaderSize = table_size;

    efi_sys_tbl->FirmwareRevision = 1;
    efi_sys_tbl->NumberOfTableEntries = EFI_NR_CONFIG_TABLES;
    offset += sizeof(EFI_SYSTEM_TABLE);
    memcpy(base_ptr + offset, xen_efi_fw_vendor, sizeof(xen_efi_fw_vendor));
    efi_sys_tbl->FirmwareVendor = (CHAR16 *)(table_addr + offset);

    offset += sizeof(xen_efi_fw_vendor);
    efi_conf_tbl = (EFI_CONFIGURATION_TABLE *)(base_ptr + offset);
    efi_conf_tbl[0].VendorGuid = (EFI_GUID)ACPI_20_TABLE_GUID;
    efi_conf_tbl[0].VendorTable = (VOID *)tbl_add[TBL_RSDP].start;
    efi_sys_tbl->ConfigurationTable = (EFI_CONFIGURATION_TABLE *)(table_addr
                                                                  + offset);

    /*
     * The memreserve table follows the configuration tables, and so is not
     * covered by Hdr.HeaderSize.  That is deliberate: the hardware domain
     * writes to it, which would otherwise invalidate the CRC32 below.
     */
    memreserve = (struct linux_efi_memreserve *)(base_ptr + table_size);
    memreserve->size = EFI_MEMRESERVE_ENTRIES;
    memreserve->count = 0;
    memreserve->next = 0;
    efi_conf_tbl[1].VendorGuid = (EFI_GUID)LINUX_EFI_MEMRESERVE_TABLE_GUID;
    efi_conf_tbl[1].VendorTable = (VOID *)(table_addr + table_size);

    if ( smbios3_usable() )
    {
        efi_conf_tbl[2].VendorGuid = (EFI_GUID)SMBIOS3_TABLE_GUID;
        efi_conf_tbl[2].VendorTable = (VOID *)efi.smbios3;
    }
    else
        efi_sys_tbl->NumberOfTableEntries--;

    xz_crc32_init();
    efi_sys_tbl->Hdr.CRC32 = xz_crc32((uint8_t *)efi_sys_tbl,
                                      efi_sys_tbl->Hdr.HeaderSize, 0);

    tbl_add[TBL_EFIT].start = table_addr;
    tbl_add[TBL_EFIT].size = table_size + EFI_MEMRESERVE_SIZE;
}

static void __init fill_efi_memory_descriptor(EFI_MEMORY_DESCRIPTOR *desc,
                                              UINT32 type,
                                              EFI_PHYSICAL_ADDRESS start,
                                              UINT64 size)
{
    desc->Type = type;
    desc->PhysicalStart = start;
    BUG_ON(size & EFI_PAGE_MASK);
    desc->NumberOfPages = EFI_SIZE_TO_PAGES(size);
    desc->Attribute = EFI_MEMORY_WB;
}

void __init acpi_create_efi_mmap_table(struct domain *d,
                                       const struct membanks *mem,
                                       struct membank tbl_add[])
{
    const struct membanks *acpi = bootinfo_get_acpi();
    EFI_MEMORY_DESCRIPTOR *desc;
    unsigned int i;
    u8 *base_ptr;

    base_ptr = d->arch.efi_acpi_table
               + acpi_get_table_offset(tbl_add, TBL_MMAP);
    desc = (EFI_MEMORY_DESCRIPTOR *)base_ptr;

    for ( i = 0; i < mem->nr_banks; i++, desc++ )
        fill_efi_memory_descriptor(desc, EfiConventionalMemory,
                                   mem->bank[i].start, mem->bank[i].size);

    for ( i = 0; i < acpi->nr_banks; i++, desc++ )
        fill_efi_memory_descriptor(desc, EfiACPIReclaimMemory,
                                   acpi->bank[i].start,
                                   acpi->bank[i].size);

    fill_efi_memory_descriptor(desc, EfiACPIReclaimMemory,
                               d->arch.efi_acpi_gpa, d->arch.efi_acpi_len);

    tbl_add[TBL_MMAP].start = d->arch.efi_acpi_gpa
                              + acpi_get_table_offset(tbl_add, TBL_MMAP);
    tbl_add[TBL_MMAP].size = sizeof(EFI_MEMORY_DESCRIPTOR)
                             * (mem->nr_banks + acpi->nr_banks + 1);

    /*
     * Linux ignores a configuration table that this map does not cover.  When
     * an ACPI bank covers it already, a second descriptor would make Linux
     * unmap the page in the middle of that bank.
     */
    if ( smbios3_usable() && !in_banks(acpi, efi.smbios3) )
    {
        fill_efi_memory_descriptor(++desc, EfiReservedMemoryType,
                                   efi.smbios3 & PAGE_MASK, PAGE_SIZE);
        tbl_add[TBL_MMAP].size += sizeof(EFI_MEMORY_DESCRIPTOR);
    }
}

/* Create /hypervisor/uefi node for efi properties. */
int __init acpi_make_efi_nodes(void *fdt, struct membank tbl_add[])
{
    int res;

    res = fdt_begin_node(fdt, "uefi");
    if ( res )
        return res;

    res = fdt_property_u64(fdt, "xen,uefi-system-table",
                           tbl_add[TBL_EFIT].start);
    if ( res )
        return res;

    res = fdt_property_u64(fdt, "xen,uefi-mmap-start",
                           tbl_add[TBL_MMAP].start);
    if ( res )
        return res;

    res = fdt_property_u32(fdt, "xen,uefi-mmap-size",
                           tbl_add[TBL_MMAP].size);
    if ( res )
        return res;

    res = fdt_property_u32(fdt, "xen,uefi-mmap-desc-size",
                           sizeof(EFI_MEMORY_DESCRIPTOR));
    if ( res )
        return res;

    res = fdt_property_u32(fdt, "xen,uefi-mmap-desc-ver", 1);
    if ( res )
        return res;

    res = fdt_end_node(fdt);

    return res;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
