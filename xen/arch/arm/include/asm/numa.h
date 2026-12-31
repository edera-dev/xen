/* SPDX-License-Identifier: GPL-2.0-only */

#ifndef ARM_NUMA_H
#define ARM_NUMA_H

#include <xen/cpumask.h>
#include <xen/types.h>

typedef uint8_t nodeid_t;

extern int srat_rev;

bool numa_disabled(void);

nodeid_t pxm_to_node(unsigned int pxm);
unsigned int numa_node_to_arch_nid(nodeid_t n);
uint8_t __node_distance(nodeid_t a, nodeid_t b);

#define arch_want_default_dmazone() false

#endif /* ARM_NUMA_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
