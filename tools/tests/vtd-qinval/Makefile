XEN_ROOT=$(CURDIR)/../../..
include $(XEN_ROOT)/tools/Rules.mk

TARGET := test-vtd-qinval

GENERATED := qinval.c qinval_defs.h qinval_entry.h

.PHONY: all
all: $(TARGET)

.PHONY: run
run: $(TARGET)
	./$<

.PHONY: clean
clean:
	$(RM) -- *.o $(TARGET) $(DEPS_RM) $(GENERATED) *.tmp

.PHONY: distclean
distclean: clean
	$(RM) -- *~

.PHONY: install
install: all
	$(INSTALL_DIR) $(DESTDIR)$(LIBEXEC)/tests
	$(INSTALL_PROG) $(TARGET) $(DESTDIR)$(LIBEXEC)/tests

.PHONY: uninstall
uninstall:
	$(RM) -- $(addprefix $(DESTDIR)$(LIBEXEC)/tests/,$(TARGET))

# The functions under test are taken from the hypervisor sources as they
# are, with static dropped so the test can call them. The forward
# declaration of invalidate_sync() ends in a semicolon, so its pattern is
# anchored at the end of the line. Generated files are written under a
# temporary name and then renamed, so an interrupted build cannot leave a
# partial file that make takes as current.
qinval.c: $(XEN_ROOT)/xen/drivers/passthrough/vtd/qinval.c
	{ echo '#include "harness.h"'; \
	  sed -n -e '/^static unsigned int __read_mostly qi_/{s/^static //;p;}' \
	         -e '/^static void print_qi_regs(/,/^}/{s/^static //;p;}' \
	         -e '/^static unsigned int qinval_next_index(/,/^}/{s/^static //;p;}' \
	         -e '/^static void qinval_update_qtail(/,/^}/{s/^static //;p;}' \
	         -e '/^static struct qinval_entry \*qi_map_entry(/,/^}/{s/^static //;p;}' \
	         -e '/^static DEFINE_PER_CPU(uint32_t, poll_slot);/{s/^static //;p;}' \
	         -e '/^static void qinval_submit_wait(/,/^}/{s/^static //;p;}' \
	         -e '/^static int __must_check queue_invalidate_context_sync(/,/^}/{s/^static //;p;}' \
	         -e '/^static int __must_check queue_invalidate_iotlb_sync(/,/^}/{s/^static //;p;}' \
	         -e '/^static int __must_check qinval_wait(/,/^}/{s/^static //;p;}' \
	         -e '/^static int __must_check invalidate_sync(struct vtd_iommu \*iommu)$$/,/^}/{s/^static //;p;}' \
	         -e '/^static int __must_check queue_invalidate_iec_sync(/,/^}/{s/^static //;p;}' \
	         -e '/^int enable_qinval(/,/^}/p' <$<; \
	} >$@.tmp
	mv -f $@.tmp $@

qinval_defs.h: $(XEN_ROOT)/xen/drivers/passthrough/vtd/qinval.c
	sed -n -e '/^#define QINVAL_/p' <$< >$@.tmp
	mv -f $@.tmp $@

qinval_entry.h: $(XEN_ROOT)/xen/drivers/passthrough/vtd/iommu.h
	sed -n -e '/^struct qinval_entry {/,/^};/p' \
	       -e '/^#define TYPE_INVAL_/p' <$< >$@.tmp
	mv -f $@.tmp $@

CFLAGS += -D__XEN_TOOLS__
CFLAGS += $(APPEND_CFLAGS)
CFLAGS += $(CFLAGS_xeninclude)
LDFLAGS += $(APPEND_LDFLAGS)

OBJS := qinval.o test-vtd-qinval.o

$(OBJS): harness.h qinval_defs.h qinval_entry.h
$(TARGET): $(OBJS)
	$(CC) $^ -o $@ $(LDFLAGS)

-include $(DEPS_INCLUDE)
