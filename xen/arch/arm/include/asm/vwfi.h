/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef ARM_VWFI_H
#define ARM_VWFI_H

struct vcpu;

/* Set whether WFE is trapped for v, which is about to return to the guest. */
void vwfi_update_wfe_trap(struct vcpu *v);

#endif /* ARM_VWFI_H */

/*
 * Local variables:
 * mode: C
 * c-file-style: "BSD"
 * c-basic-offset: 4
 * indent-tabs-mode: nil
 * End:
 */
