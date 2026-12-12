/* SPDX-License-Identifier: GPL-2.0 */
/*
 * xen/common/pv_iommu.c
 *
 * PV-IOMMU hypercall interface.
 */

#include <xen/errno.h>
#include <xen/param.h>
#include <xen/mm.h>
#include <xen/lib.h>
#include <xen/iommu.h>
#include <xen/vpci.h>
#include <xen/sched.h>
#include <xen/iocap.h>
#include <xen/mm-frame.h>
#include <xen/pci.h>
#include <xen/guest_access.h>
#include <asm/p2m.h>
#include <asm/event.h>
#include <asm/mm.h>
#include <asm/iommu.h>
#include <public/pv-iommu.h>

#define PVIOMMU_PREFIX "[PV-IOMMU] "

/*
 * Arm has neither p2m_is_mmio() nor the get_gfn()/put_gfn() reference
 * counting x86 uses; a p2m_lookup() hands back the type with no reference
 * taken, and device memory shows up as one of the direct MMIO types.
 */
#ifdef CONFIG_X86
#define pv_iommu_is_mmio(t) p2m_is_mmio(t)
#else
#define pv_iommu_is_mmio(t) ((t) == p2m_mmio_direct_dev || \
                             (t) == p2m_mmio_direct_nc ||  \
                             (t) == p2m_mmio_direct_c)
#endif

static int get_paged_frame(struct domain *d, gfn_t gfn, mfn_t *mfn,
                           struct page_info **page, bool readonly)
{
    int ret = 0;
    p2m_type_t p2mt = p2m_invalid;

    #ifdef CONFIG_X86
    /*
     * Unshare even for a read-only mapping: a shared page is owned by
     * dom_cow, which the ownership check below would refuse.
     */
    p2m_query_t query = P2M_ALLOC | P2M_UNSHARE;

    *mfn = get_gfn_type(d, gfn_x(gfn), &p2mt, query);
    #else
    *mfn = p2m_lookup(d, gfn, &p2mt);
    #endif

    if ( mfn_eq(*mfn, INVALID_MFN) )
    {
        /* No mapping ? */
        gprintk(XENLOG_G_WARNING, PVIOMMU_PREFIX
                "Trying to map to non-backed page frame (gfn=%"PRI_gfn" p2mt=%d)\n",
                gfn_x(gfn), p2mt);

        ret = -ENOENT;
    }
#ifdef CONFIG_X86
    /*
     * Don't hand a device write access the CPU doesn't have: a read-only RAM
     * page, or MMIO Xen keeps read-only (e.g. MSI-X tables). Upstream's p2m
     * code drops IOMMUF_writable for these.
     */
    else if ( !readonly &&
              (p2mt == p2m_ram_ro ||
               rangeset_contains_singleton(mmio_ro_ranges, mfn_x(*mfn))) )
        ret = -EPERM;
#endif
    else if ( p2m_is_any_ram(p2mt) && mfn_valid(*mfn) )
    {
        struct domain *owner;

        *page = mfn_to_page(*mfn);
        owner = page_get_owner_and_reference(*page);
        if ( !owner || (owner != d && !is_hardware_domain(d)) )
        {
            /* TODO: foreign mappings when d is not privileged ? */
            /* No reference is taken on a frame with no owner, e.g. a free one. */
            if ( owner )
                put_page(*page);
            *page = NULL;
            ret = -EPERM;
        }
        else if ( !iommu_get_mapped_page_type(*page) )
        {
            put_page(*page);
            *page = NULL;
            ret = -EBUSY;
        }
        else
            ret = 0;
    }
    else if ( pv_iommu_is_mmio(p2mt) ||
              iomem_access_permitted(d, mfn_x(*mfn),mfn_x(*mfn)) )
    {
        *page = NULL;
        ret = 0;

        /*
         * Unmap and context teardown drop a reference on every mapped frame
         * that has a struct page_info, and MMIO can have one too (e.g. a BAR
         * below max_page, owned by dom_io). Take the matching reference here
         * so the two stay balanced.
         */
        if ( mfn_valid(*mfn) )
        {
            *page = mfn_to_page(*mfn);

            if ( !page_get_owner_and_reference(*page) )
            {
                *page = NULL;
                ret = -EPERM;
            }
            else if ( !iommu_get_mapped_page_type(*page) )
            {
                put_page(*page);
                *page = NULL;
                ret = -EBUSY;
            }
        }
    }
    else
    {
        gprintk(XENLOG_WARNING, PVIOMMU_PREFIX
                "Unexpected p2mt %d (gfn=%"PRI_gfn" mfn=%"PRI_mfn")\n",
                p2mt, gfn_x(gfn), mfn_x(*mfn));

        ret = -EPERM;
    }

#ifdef CONFIG_X86
    /* Paired with get_gfn_type() above, so no path may return before it. */
    put_gfn(d, gfn_x(gfn));
#endif
    return ret;
}

static bool can_use_iommu_check(struct domain *d)
{
    if ( !is_iommu_enabled(d) )
    {
        gprintk(XENLOG_WARNING, PVIOMMU_PREFIX "IOMMU disabled for this domain\n");
        return false;
    }

    if ( !dom_iommu(d)->allow_pv_iommu )
    {
        gprintk(XENLOG_WARNING, PVIOMMU_PREFIX "PV-IOMMU disabled for this domain\n");
        return false;
    }

    return true;
}

static long capabilities_op(struct pv_iommu_capabilities *cap, struct domain *d)
{
    cap->max_ctx_no = d->iommu.other_contexts.count;
    cap->max_iova_addr = iommu_get_max_iova(d);

    cap->max_pasid = 0; /* TODO */
    cap->cap_flags = 0;

    if ( !dom_iommu(d)->no_dma )
        cap->cap_flags |= IOMMUCAP_default_identity;

    cap->cap_flags |= IOMMUCAP_deferred_flush;

    cap->pgsize_mask = PAGE_SIZE_4K;

    return 0;
}

/*
 * The arena is allocated without an owner, so nothing accounts for it, and
 * the context array is sized per domain. Both are chosen by the guest.
 */
#define PVIOMMU_MAX_CTX_NO      1023
#define PVIOMMU_MAX_ARENA_ORDER 14

static long init_op(struct pv_iommu_init *init, struct domain *d)
{
    if (init->max_ctx_no > PVIOMMU_MAX_CTX_NO ||
        init->arena_order > PVIOMMU_MAX_ARENA_ORDER)
        return -E2BIG;

    return iommu_domain_pviommu_init(d, init->max_ctx_no + 1, init->arena_order);
}

static long alloc_context_op(struct pv_iommu_alloc *alloc, struct domain *d)
{
    uint16_t ctx_no = 0;
    int status = 0;

    status = iommu_context_alloc(d, &ctx_no, 0);

    if ( status )
        return status;

    gprintk(XENLOG_INFO, PVIOMMU_PREFIX "Created IOMMU context %hu\n", ctx_no);

    alloc->ctx_no = ctx_no;
    return 0;
}

static long free_context_op(struct pv_iommu_free *free, struct domain *d)
{
    int flags = IOMMU_TEARDOWN_PREEMPT;

    if ( !free->ctx_no )
        return -EINVAL;

    if ( free->free_flags & IOMMU_FREE_reattach_default )
        flags |= IOMMU_TEARDOWN_REATTACH_DEFAULT;

    return iommu_context_free(d, free->ctx_no, flags);
}

#ifdef CONFIG_HAS_PCI
static long reattach_device_op(struct pv_iommu_reattach_device *reattach,
                               struct domain *d)
{
    int ret;
    const struct pci_dev *pdev = NULL;
    struct physdev_pci_device dev = reattach->dev;
    pci_sbdf_t sbdf = PCI_SBDF(dev.seg, dev.bus, dev.devfn);

    pcidevs_lock();

    /*
     * The hardware domain sees machine addresses, so its BDFs are the real
     * ones and a plain lookup works.
     *
     * A guest sees whatever it was given. With vPCI that is a virtual SBDF
     * this domain invented, so translate it. Failing that, accept a machine
     * SBDF naming a device this domain owns -- a PV guest driving pcifront
     * gets its virtual BDF from pciback in the hardware domain, which the
     * hypervisor never sees and so cannot translate, and instead learns the
     * machine BDF out of its own xenstore entries.
     */
#ifdef CONFIG_HAS_VPCI
    if ( !is_hardware_domain(d) )
    {
        read_lock(&d->pci_lock);
        pdev = vpci_get_pdev_by_guest_sbdf(d, sbdf);
        read_unlock(&d->pci_lock);
    }
#endif

    if ( !pdev )
        pdev = pci_get_pdev(d, sbdf);

    if ( !pdev )
    {
        pcidevs_unlock();
        return -ENODEV;
    }

    ret = iommu_reattach_context(d, d, (struct pci_dev *)pdev,
                                 reattach->ctx_no);

    pcidevs_unlock();
    return ret;
}
#else /* !CONFIG_HAS_PCI */
static long reattach_device_op(struct pv_iommu_reattach_device *reattach,
                               struct domain *d)
{
    /* Devices are named by machine BDF, which only makes sense with PCI. */
    return -EOPNOTSUPP;
}
#endif /* CONFIG_HAS_PCI */

/*
 * Whether a map refuses to overwrite an existing mapping. Checking costs a
 * page table walk per page; a guest that maps a large region a page at a time
 * pays it for every one.
 */
static bool __read_mostly pv_iommu_check_conflicts;
boolean_param("pv-iommu-check-conflicts", pv_iommu_check_conflicts);

/*
 * The last DFN the context's IOMMU can address. A larger one would be
 * silently truncated by the driver to a smaller DFN, which then escapes
 * the identity-map check made on the DFN as given.
 */
static unsigned long max_dfn(struct domain *d)
{
    uint64_t max = iommu_get_max_iova(d);

    return max ? max >> PAGE_SHIFT : ~0UL;
}

/*
 * A map or unmap is preempted only after a multiple of this many pages, so the
 * page it resumes at leaves the low bits of the hypercall's subop argument free
 * for the subop itself (see do_iommu_op()).
 */
#define PVIOMMU_PREEMPT_PAGES 256U
#define PVIOMMU_SUBOP_MASK    (PVIOMMU_PREEMPT_PAGES - 1)

/*
 * Whether a map or unmap of nr pages that has just done page i should stop
 * there and be resumed. Never after the last page, which would leave a
 * continuation with nothing to do.
 */
static bool preempt_after(size_t i, uint32_t nr)
{
    return !((i + 1) % PVIOMMU_PREEMPT_PAGES) && i + 1 < nr &&
           hypercall_preempt_check();
}

/*
 * Maps the request's pages from *start on. If preempted, returns -ERESTART
 * with *start set to the page to resume at. The request is left as the caller
 * passed it, apart from mapped.
 */
static long map_pages_op(struct pv_iommu_map_pages *map, struct domain *d,
                         unsigned int *start)
{
    struct iommu_context *ctx;
    int ret = 0, flush_ret;
    struct page_info *page = NULL;
    mfn_t mfn, mfn_lookup;
    unsigned int lookup_flags, flags = 0, flush_flags = 0;
    unsigned int first = *start;
    size_t i = first;
    dfn_t dfn0 = _dfn(map->dfn + first); /* the first DFN this call maps */
    unsigned long last_dfn;

    /* A continuation never resumes at or past the last page. */
    if ( first && first >= map->nr_pages )
        return -EINVAL;

    /*
     * VT-d treats an entry with neither permission as not present, so
     * neither unmap nor the teardown walk would find it to return the page
     * reference the map takes.
     */
    if ( !(map->map_flags & (IOMMU_MAP_readable | IOMMU_MAP_writeable)) )
        return -EINVAL;

    if ( !map->ctx_no || !(ctx = iommu_get_context(d, map->ctx_no)) )
        return -EINVAL;

    /*
     * Each mapped frame carries a page reference that only an unmap or the
     * context teardown's cleanup walk returns. Refuse new mappings once the
     * domain or the context is on its way out: the context lock is held by
     * teardown, so a map that got in before it will be seen by the cleanup
     * walk, and one that comes after fails here.
     */
    if ( d->is_dying || ctx->dying )
    {
        iommu_put_context(ctx);
        return -ESRCH;
    }

    last_dfn = max_dfn(d);

    if ( map->map_flags & IOMMU_MAP_readable )
        flags |= IOMMUF_readable;

    if ( map->map_flags & IOMMU_MAP_writeable )
        flags |= IOMMUF_writable;

    /*
     * Never let a map replace what is already there: the old frame's page
     * reference would be lost, and mapping the same frame again would take
     * a second reference only one unmap returns, so the domain could never
     * be reaped. The drivers check as they install the entry, which costs
     * nothing, unlike the lookup below.
     */
    flags |= IOMMUF_no_replace;

    for (i = first; i < map->nr_pages; i++)
    {
        gfn_t gfn = _gfn(map->gfn + i);
        dfn_t dfn = _dfn(map->dfn + i);

        if ( dfn_x(dfn) > last_dfn )
        {
            ret = -EINVAL;
            break;
        }

#ifdef CONFIG_X86
        /* Each DFN in turn, not just the first one. */
        if ( iommu_identity_map_check(d, ctx, _mfn(dfn_x(dfn))) )
        {
            ret = -EADDRNOTAVAIL;
            break;
        }
#endif

        ret = get_paged_frame(d, gfn, &mfn, &page,
                              !(flags & IOMMUF_writable));

        if ( ret )
            break;

        /*
         * Check for conflict with existing mappings. This costs a page table
         * walk per page on top of the one the mapping itself does, which for a
         * large mapping is the dominant cost, so allow it to be skipped.
         */
        if ( pv_iommu_check_conflicts &&
             !iommu_lookup_page(d, dfn, &mfn_lookup, &lookup_flags, map->ctx_no) )
        {
            if ( page && mfn_valid(mfn) )
                iommu_put_mapped_page(page);

            ret = -EADDRINUSE;
            break;
        }

        ret = iommu_map(d, dfn, mfn, 1, flags, &flush_flags, map->ctx_no);

        if ( ret )
        {
            if ( page && mfn_valid(mfn) )
                iommu_put_mapped_page(page);

            /* Same answer as the explicit conflict check gives. */
            if ( ret == -EEXIST )
                ret = -EADDRINUSE;

            break;
        }

        map->mapped++;

        if ( preempt_after(i, map->nr_pages) )
        {
            *start = ++i;
            ret = -ERESTART;
            break;
        }
    }

    /*
     * Only entries the map added can wait for flush_pages_op(). One that
     * changed a present entry, such as by merging a run into a superpage, may
     * have freed a table the IOMMU still caches, and flushes now.
     */
    if ( (map->map_flags & IOMMU_MAP_no_flush) &&
         !(flush_flags & ~IOMMU_FLUSHF_added) )
        flush_ret = 0;
    else
        flush_ret = iommu_iotlb_flush(d, dfn0, i - first, flush_flags,
                                      map->ctx_no);

    iommu_put_context(ctx);

    if ( flush_ret )
        gprintk(XENLOG_G_WARNING, PVIOMMU_PREFIX
                "Flush operation failed for %d (%d)\n", ctx->id, flush_ret);

    return ret;
}

static long flush_pages_op(struct pv_iommu_flush_pages *flush, struct domain *d)
{
    struct iommu_context *ctx;
    int ret;

    if ( !flush->ctx_no || !(ctx = iommu_get_context(d, flush->ctx_no)) )
        return -EINVAL;

    /*
     * map_pages_op() defers the flush only for entries it added, so the
     * flush an added mapping needs is enough.
     */
    ret = iommu_iotlb_flush(d, _dfn(flush->dfn), flush->nr_pages,
                            IOMMU_FLUSHF_added, flush->ctx_no);

    iommu_put_context(ctx);

    return ret;
}

/* Frames unmapped before their references are dropped (see below). */
#define UNMAP_BATCH 64

/*
 * Flush the IOTLB for a run of just-unmapped DFNs, and only then drop the
 * page references their frames held. Dropping a reference first would let
 * the frame be freed or retyped (e.g. pinned as a PV page table) while a
 * device could still reach it through a stale IOTLB entry. If the flush
 * fails, keep the references: leaking the frames is safe, freeing them
 * isn't.
 */
static void unmap_finish_batch(struct domain *d, uint16_t ctx_no, dfn_t dfn,
                              const mfn_t *mfns, unsigned int nr,
                              unsigned int *flush_flags)
{
    unsigned int j;
    int rc;

    rc = iommu_iotlb_flush(d, dfn, nr, *flush_flags, ctx_no);
    *flush_flags = 0;

    if ( rc )
    {
        printk(XENLOG_WARNING PVIOMMU_PREFIX
               "%pd: flush failed for c%u (%d), keeping %u frames referenced\n",
               d, ctx_no, rc, nr);
        return;
    }

    for ( j = 0; j < nr; j++ )
        if ( mfn_valid(mfns[j]) )
            iommu_put_mapped_page(mfn_to_page(mfns[j]));
}

/* As map_pages_op(), for an unmap. */
static long unmap_pages_op(struct pv_iommu_unmap_pages *unmap, struct domain *d,
                           unsigned int *start)
{
    struct iommu_context *ctx;
    mfn_t mfn, batch[UNMAP_BATCH];
    int ret = 0;
    unsigned int flags, flush_flags = 0, nr = 0;
    unsigned int first = *start;
    size_t i = first;
    dfn_t batch_dfn = _dfn(unmap->dfn + first);
    unsigned long last_dfn;

    if ( first && first >= unmap->nr_pages )
        return -EINVAL;

    if ( !unmap->ctx_no || !(ctx = iommu_get_context(d, unmap->ctx_no)) )
        return -EINVAL;

    last_dfn = max_dfn(d);

    for (i = first; i < unmap->nr_pages; i++)
    {
        dfn_t dfn = _dfn(unmap->dfn + i);

        if ( dfn_x(dfn) > last_dfn )
        {
            ret = -EINVAL;
            break;
        }

#ifdef CONFIG_X86
        if ( iommu_identity_map_check(d, ctx, _mfn(dfn_x(dfn))) )
        {
            ret = -EADDRNOTAVAIL;
            break;
        }
#endif

        /* Check if there is a valid mapping for this domain */
        if ( iommu_lookup_page(d, dfn, &mfn, &flags, unmap->ctx_no) ) {
            ret = -ENOENT;
            break;
        }

        ret = iommu_unmap(d, dfn, 1, 0, &flush_flags, unmap->ctx_no);

        if ( ret )
            break;

        unmap->unmapped++;

        /* The reference is dropped once the IOTLB has been flushed. */
        batch[nr++] = mfn;
        if ( nr == ARRAY_SIZE(batch) )
        {
            unmap_finish_batch(d, unmap->ctx_no, batch_dfn, batch, nr,
                               &flush_flags);
            batch_dfn = dfn_add(dfn, 1);
            nr = 0;
        }

        if ( preempt_after(i, unmap->nr_pages) )
        {
            *start = ++i;
            ret = -ERESTART;
            break;
        }
    }

    if ( nr )
        unmap_finish_batch(d, unmap->ctx_no, batch_dfn, batch, nr,
                           &flush_flags);

    iommu_put_context(ctx);

    return ret;
}

static long do_iommu_subop(int subop, XEN_GUEST_HANDLE_PARAM(void) arg,
                           struct domain *d, bool remote, unsigned int *start);

static long remote_cmd_op(struct pv_iommu_remote_cmd *remote_cmd,
                          struct domain *current_domain, unsigned int *start)
{
    long ret = 0;
    struct domain *d;

    /* TODO: use a better permission logic */
    if ( !is_hardware_domain(current_domain) )
        return -EPERM;

    d = get_domain_by_id(remote_cmd->domid);

    if ( !d )
        return -ENOENT;

    /*
     * do_iommu_op() vets the domain it is about to act on, but that is the
     * caller, not the domain named here.
     */
    if ( !can_use_iommu_check(d) )
    {
        put_domain(d);
        return -ENODEV;
    }

    ret = do_iommu_subop(remote_cmd->subop,
                         guest_handle_to_param(remote_cmd->arg, void), d,
                         true, start);

    put_domain(d);

    return ret;
}

static long do_iommu_subop(int subop, XEN_GUEST_HANDLE_PARAM(void) arg,
                           struct domain *d, bool remote, unsigned int *start)
{
    long ret = 0;

    /* Only a map or an unmap is resumed part way through. */
    if ( *start && subop != IOMMU_map_pages && subop != IOMMU_unmap_pages &&
         subop != IOMMU_remote_cmd )
        return -EOPNOTSUPP;

    switch ( subop )
    {
        case IOMMU_noop:
            break;

        case IOMMU_query_capabilities:
        {
            struct pv_iommu_capabilities cap;

            ret = capabilities_op(&cap, d);

            if ( unlikely(copy_to_guest(arg, &cap, 1)) )
                ret = -EFAULT;

            break;
        }

        case IOMMU_init:
        {
            struct pv_iommu_init init;

            if ( unlikely(copy_from_guest(&init, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = init_op(&init, d);
            gdprintk(XENLOG_INFO, PVIOMMU_PREFIX "init -> %ld\n", ret);
            break;
        }

        case IOMMU_alloc_context:
        {
            struct pv_iommu_alloc alloc;

            if ( unlikely(copy_from_guest(&alloc, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = alloc_context_op(&alloc, d);

            if ( unlikely(copy_to_guest(arg, &alloc, 1)) )
                ret = -EFAULT;

            gdprintk(XENLOG_INFO, PVIOMMU_PREFIX
                     "alloc_context(flags:%x) -> ctx_no: %d, ret=%ld\n",
                     alloc.alloc_flags, alloc.ctx_no, ret);
            break;
        }

        case IOMMU_free_context:
        {
            struct pv_iommu_free free;

            if ( unlikely(copy_from_guest(&free, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = free_context_op(&free, d);
            gdprintk(XENLOG_INFO, PVIOMMU_PREFIX
                     "free_context(ctx_no:%d) -> %ld\n", free.ctx_no, ret);
            break;
        }

        case IOMMU_reattach_device:
        {
            struct pv_iommu_reattach_device reattach;

            if ( unlikely(copy_from_guest(&reattach, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = reattach_device_op(&reattach, d);
            gdprintk(XENLOG_INFO, PVIOMMU_PREFIX
                     "reattach(ctx_no:%d, bus:%02x, devfn:%2x) -> %ld\n",
                     reattach.ctx_no, reattach.dev.bus, reattach.dev.devfn, ret);
            break;
        }

        case IOMMU_map_pages:
        {
            struct pv_iommu_map_pages map;

            if ( unlikely(copy_from_guest(&map, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = map_pages_op(&map, d, start);

            if ( unlikely(copy_to_guest(arg, &map, 1)) )
                ret = -EFAULT;

            break;
        }

        case IOMMU_flush_pages:
        {
            struct pv_iommu_flush_pages flush;

            if ( unlikely(copy_from_guest(&flush, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = flush_pages_op(&flush, d);

            break;
        }

        case IOMMU_unmap_pages:
        {
            struct pv_iommu_unmap_pages unmap;

            if ( unlikely(copy_from_guest(&unmap, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = unmap_pages_op(&unmap, d, start);

            if ( unlikely(copy_to_guest(arg, &unmap, 1)) )
                ret = -EFAULT;

            break;
        }

        case IOMMU_remote_cmd:
        {
            struct pv_iommu_remote_cmd remote_cmd;

            if ( remote )
            {
                /* Prevent remote_cmd from being called recursively */
                ret = -EINVAL;
                break;
            }

            if ( unlikely(copy_from_guest(&remote_cmd, arg, 1)) )
            {
                ret = -EFAULT;
                break;
            }

            ret = remote_cmd_op(&remote_cmd, d, start);
            break;
        }

        /*
         * TODO
         */
        case IOMMU_alloc_nested:
        {
            ret = -EOPNOTSUPP;
            break;
        }

        case IOMMU_flush_nested:
        {
            ret = -EOPNOTSUPP;
            break;
        }

        case IOMMU_attach_pasid:
        {
            ret = -EOPNOTSUPP;
            break;
        }

        case IOMMU_detach_pasid:
        {
            ret = -EOPNOTSUPP;
            break;
        }

        default:
            return -EOPNOTSUPP;
    }

    return ret;
}

long do_iommu_op(unsigned int subop, XEN_GUEST_HANDLE_PARAM(void) arg)
{
    long ret = 0;
    struct domain *d = current->domain;
    /*
     * The bits above the subop number are the page a preempted map or unmap
     * resumes at, a multiple of PVIOMMU_PREEMPT_PAGES. Keeping it here rather
     * than in the request leaves the request as the caller passed it. A caller
     * can set them too, so a resumed call checks each page as a new one does.
     */
    unsigned int start = subop & ~PVIOMMU_SUBOP_MASK;

    BUILD_BUG_ON(IOMMU_flush_pages > PVIOMMU_SUBOP_MASK);

    if ( !can_use_iommu_check(d) )
        return -ENODEV;

    subop &= PVIOMMU_SUBOP_MASK;
    ret = do_iommu_subop(subop, arg, d, false, &start);

    if ( ret == -ERESTART )
    {
        ASSERT(!(start & PVIOMMU_SUBOP_MASK));
        return hypercall_create_continuation(__HYPERVISOR_iommu_op, "ih",
                                             subop | start, arg);
    }

    return ret;
}

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * tab-width: 4
 * indent-tabs-mode: nil
 * End:
 */
