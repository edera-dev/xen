# What checks this repo has, and what runs on a PR

Start with the fact that shapes every coverage answer: **a GitHub pull request
boots the arm64 builds, the shipped one and two debug ones, only on emulated
machines and only as far as a busybox dom0, and boots the x86_64 build only
with an XTF test as dom0.** A pull request is compiled, unit tested, and booted
that far:

- `.github/workflows/build.yml` compiles the hypervisor in the configurations
  Edera ships, x86_64 and arm64. It also compiles arm64 with PCI passthrough,
  with DEBUG and UBSAN, and with all three, which Edera does not ship. Then it
  boots the shipped arm64 build and the two debug builds; see "Boot tests"
  below. It also boots the x86_64 build with each XTF test in
  `.github/xtf/tests`; see "XTF tests" below.
- `.github/workflows/unit-tests.yml` runs the host unit tests in `tools/tests`;
  see "Unit tests" below.
- `.github/workflows/qa-dispatch.yml` hands the pull request to
  `edera-dev/xen-qa`, which boots x86 Xen under QEMU, but only when the
  `XENQA_DISPATCH_TOKEN` secret is set, and its result is advisory.

`.github/workflows/coverity.yml` is `workflow_dispatch` and `schedule` only,
with a comment saying so explicitly: it scans release code, not pull requests.
The upstream project's own CI is GitLab-based, under `automation/gitlab-ci/`,
and does not trigger from this repository's pull requests. The other workflows
that run on a pull request build nothing: the advisory review checks, and the
upstream rebase self-test, which runs only when the rebase scripts change.

So a coverage review here is mostly not "which test file covers this". It is
"what would have to run, and where does it live", except for code that a test
in `tools/tests` compiles, that the arm64 boot reaches, or that an XTF test in
`.github/xtf/tests` exercises.

## Unit tests

`.github/workflows/unit-tests.yml` runs on every pull request and every push to
an `edera/**` branch, on x86_64 and arm64 runners. It runs every directory in
`tools/tests` except a skip list:

- `mem-claim`, `paging-mempool`, `resource`, `tsx` and `xenstore`, which call a
  running Xen;
- `x86_emulator`, whose EVEX cases run only on a CPU with AVX-512, so its
  result depends on the hardware the runner gets;
- on arm64, the x86-only `cpu-policy`, `tsx` and `x86_emulator`.

A new test directory runs with no change to the workflow. Each test compiles
one hypervisor source file into a host program with a small harness, so it
covers the logic of that file, not how the hypervisor uses it.

The tests below cover downstream code, and the rest are upstream's tests of
upstream code.

- `tools/tests/domain-copy-range` covers `XENMEM_domain_copy_range`, built from
  `domain_copy_range()` in `xen/common/memory.c`. A write must fill each frame
  from its page of the caller's buffer. A write whose page of the buffer
  cannot be read must fail with `-EFAULT` and leave that frame as it was, with
  the frames before it written, both for a PV caller, whose copy zero-fills on
  a fault, and for an HVM one, and both for a page-aligned buffer and one whose
  page spans two of the caller's pages. An HVM caller's page-aligned write must
  read the buffer only once per frame, a call with no frames must return 0
  without reading it, and a read must copy each frame out. The page lookup and
  the copy from the caller are stand-ins, so it does not cover the p2m types a
  real lookup returns, per-frame `errs`, continuations, or Arm's copy.
- `tools/tests/dsdt` covers the Arm AML walker in `xen/arch/arm/acpi/dsdt.c`,
  `acpi_pci_get_host_bridge_windows()`: finding a host bridge by a string or
  EisaId `_HID` or `_CID`, reading `_SEG` in every integer encoding and
  refusing a `_SEG` it cannot read, taking the memory windows from `_CRS`, and
  stepping over Methods, Packages and nested Devices. Its tables are compiled
  by iasl, and each ends where an unreadable page begins, so a read past the
  end of a table fails the test. It does not cover a host bridge in an SSDT,
  which the walker does not read, or several host bridges on one segment.
- `tools/tests/iommu` covers `iommu_domain_pviommu_init()`, which
  `IOMMU_init` calls, and `iommu_context_teardown()`, which
  `IOMMU_free_context` calls, built on their own from
  `xen/drivers/passthrough/iommu.c`. A refused init, for an arena of order 0,
  a failed arena, bitmap or context table allocation, or a count of zero,
  must free what it allocated and let the next init succeed. A second init
  after a successful one must be refused. A free refused because a device is
  still in the context, or cannot be moved out, must leave the context
  usable. A teardown that goes ahead must move every device to context 0 and
  mark the context dying before the platform frees it. The allocator, the
  arch and platform hooks and the device move are stand-ins, so it does not
  cover the arena, the VT-d or AMD-Vi teardown, two calls racing, or the rest
  of `iommu.c`.
- `tools/tests/iommu-teardown` covers a domain's default context on the
  VT-d and AMD-Vi drivers from context init to domain teardown, built from
  their context init, teardown and IOTLB flush functions and x86's list setup
  and identity map teardown. Teardown must leave no allocation, page-table
  page, root, identity map or DID behind, whether the domain's resources were
  relinquished first, the domain's creation failed after the context was set
  up, or the context's init failed at its DID map, its device counts, its
  root table or for want of a DID, including on VT-d with the p2m's tables
  shared. A flush after teardown, as the p2m teardown that follows sends,
  must send nothing, and a flush of a context in use must reach each IOMMU
  it has devices behind, under its DID. The IOMMUs, allocators and commands
  are stand-ins, so it does not cover the order in which
  `arch_domain_destroy()` runs these, or a real IOTLB.
- `tools/tests/iort` covers the IORT parser in `xen/arch/arm/acpi/iort.c`:
  translating a requester ID through an SMMUv3 to its StreamID and its
  DeviceID, stopping a mapping loop, and the IORT built for the hardware
  domain, which has no SMMUv3, gives the same DeviceIDs, keeps each root
  complex on its own ITS group, and is refused when a range cannot stay
  contiguous. It also covers a node whose mapping offset is past the table,
  taking the MSI base from the first ITS that the MADT describes, and which
  mapping takes an ID that two mappings claim, single mappings among them. A
  root complex whose first mapping has an ID count one too large, as QEMU's
  has, is covered both in a lookup and in the IORT built for the hardware
  domain. Its tables are built from Xen's own ACPICA structures, except the
  IORTs of a Graviton3 and a one-socket Graviton4 instance, kept as their
  firmware gives them. Those have what no built table has: a node longer
  than its mappings, root complex node data that is not zero, and a PMCG
  node that refers to the SMMUv3. For them the hardware domain's IORT must
  also keep the root complex's revision and node data. Both the firmware's
  table and the hardware domain's buffer end where an unreadable page
  begins. It does not cover a single mapping in the hardware domain's IORT,
  an SMMUv3's own single mapping, `iort_init()` refusing a table, named
  components, or the table of a real platform with more than one ITS group.
- `tools/tests/log-q16` covers the fixed-point logarithms in
  `xen/lib/log-q16.c` that `dom0_mem=ln` sizes dom0 with, but not the parsing
  of `dom0_mem` or the sizing curve itself.
- `tools/tests/pci-sbdf` covers `PCI_SBDF()` and `pci_sbdf_t`, taken from
  `xen/include/xen/pci.h` as they are. Each of the macro's three forms must
  give the same SBDF and fields for segments from 0 to 0xffff, and the test
  is built to trap on a shift whose result does not fit its type, so a
  segment that shifts into the sign bit of an `int` fails it. It does not
  cover the callers, or the places that build an SBDF without the macro.
- `tools/tests/pv-iommu` covers `IOMMU_map_pages` and `IOMMU_unmap_pages` in
  `xen/common/pv-iommu.c`, built as for x86 without PCI and called through
  `do_iommu_op()`. A map with neither `IOMMU_MAP_readable` nor
  `IOMMU_MAP_writeable`, or with only `IOMMU_MAP_no_flush` or
  `IOMMU_MAP_cache`, must be refused with `-EINVAL` before any page reference
  is taken or any context is held. A read, write or read-write map must write
  one entry with those permissions and keep one reference. A map of a free
  frame, which has no reference to take, or of a frame another domain owns
  must be refused with `-EPERM`, leave the frame's references as they were,
  and put back the gfn it got. A map or unmap of hundreds of pages that Xen
  preempts each time it checks, made again by the test as a guest does, must
  be preempted every 256 pages and not after its last, map or unmap and flush
  each page once, and leave the caller's request as it passed it apart from
  the count it adds to. That holds through `IOMMU_remote_cmd`, for a map
  refused part way, and for two runs mapped with one request as Linux does.
  Resume bits, which a caller can set itself, must be refused on a subop that
  is never resumed and at or past a map's last page. The IOMMU core and the
  p2m are stand-ins, so it does not reach the VT-d or AMD-Vi drivers, context
  teardown, or the Arm path.
- `tools/tests/spcr` covers `xen/arch/arm/acpi/spcr.c`, which decides whether
  to hide the SPCR's PCI UART, Xen's console, from the hardware domain: each
  reason to keep it visible, the bridge scan that finds the port above it, an
  error from making that port read-only, the choice of MCFG window, and the
  parts of the UART's page that read as all ones around the hardware domain's
  vuart. Each case lays out a configuration space in memory. It does not
  cover a hardware domain without a vuart, or several host bridges in one
  MCFG window.
- `tools/tests/vwfi` covers `xen/arch/arm/vwfi.c`, what a vCPU does with its
  CPU while it waits for a lock (WFE) or for an interrupt (WFI). WFE must be
  trapped unless no other unit waits for the CPU, and never with
  `vwfi=native`. How long a vCPU spins before it blocks must follow from its
  last waits. It must stop when that time is up and at a softirq, and not spin
  at all if it may not or with `vwfi=native`. An event and the kick for it are
  tried before every step of the spin, and the vCPU must find the event, soon
  after the kick, or have an IPI sent. The scheduler is a stand-in, so it does
  not cover how Credit2 tells whether another unit waits, how the CPUs learn
  that one starts to, or that a unit that wakes up gets a CPU that is only
  spun on, which the `vwfi-spin-us` boot cases run. The test runs on one CPU
  and steps in as the other one, so it does not cover memory ordering.

## Boot tests

The `boot` job in `.github/workflows/build.yml` runs on every pull request and
every push to an `edera/**` branch. It boots the shipped arm64 build with
`.github/boot/run-arm64.sh` on QEMU's virt machine, which describes itself
only through UEFI and ACPI, with GICv3, an ITS and an SMMUv3. dom0 is the
arm64 host kernel that protect ships, with a busybox init. A boot fails on a
crash or on a `WARN()` in Xen or dom0, when dom0 gets no IORT from Xen, and
when dom0 does not run init to the end. A warning that is only a log message
does not fail it.

The job also boots the debug build on the graviton4 machine, where a failed
ASSERT or a report from UBSAN fails the boot. That build leaves out UBSAN's
alignment check: ACPICA reads misaligned XSDT entries on purpose, and arm64
handles misaligned loads.

The job also boots the debug build with PCI passthrough on the graviton4
machine, with the `pci-passthrough` cases. In that build Xen registers the
host bridge from the MCFG, and dom0 reports each PCI device to Xen. The build
has no SMMUv3 driver, so the IOMMU is off and dom0 gets no vPCI. The release
build with PCI passthrough is compiled but not booted.

The job also boots the shipped build and the two debug builds on the graviton4
machine with the `spcr-pci-uart` cases, which give Xen a PCI UART as its
console. QEMU's virt machine cannot, so those jobs build QEMU, once for each
change to `.github/boot/qemu`, from a release with the patches there: the SPCR
can name a PCI UART, whose decoding stays on, `pci-serial` can have its
registers in a memory BAR and Graviton's IDs, and the host bridge's `_DSM` can
ask the OS to keep the firmware's PCI layout, as Graviton's does. One more
patch backports an upstream fix that no release has yet: without it, two CPUs
that contend for a Xen spinlock can both sleep in WFE and hang the boot.

Each file in `.github/boot/machines` imitates the platform of a Graviton
generation: its core, as near as QEMU has one, and its sockets, each a NUMA
node. Every machine has the same four cores and 2G of memory. A boot checks
that Xen brings up every core, that dom0 gets them all, and the Spectre-BHB
sequence that Xen picks for the core.

Each directory in `.github/boot/cases` holds the cases for one Xen option. A
case changes the Xen command line, the memory or the emulated machine, may run
commands in dom0, and checks what Xen does. The boot job's matrix names each
directory that runs, and one job boots its cases in turn; a directory the
matrix does not name never runs.
`dom0-mem-default` covers the size arm64 Xen gives dom0 when `dom0_mem` is not
set. `pci-passthrough` covers the host bridge that Xen registers from the
MCFG and the windows it reads for it, and Xen accepting each PCI device that
dom0 reports. `pci-scan` covers Xen ignoring that option when it boots with
ACPI. Only the builds with PCI passthrough compile the option, so its cases
boot the debug one. `spcr-pci-uart` covers Xen hiding its PCI console from
dom0 behind a read-only port, which drops dom0's writes, with the console's
register page empty but for the vuart; keeping the console visible when it is
one of several functions; and hiding it on the root bus, where it has no
port. `vwfi-spin-us` covers an interrupt ending the spin of the vCPU that it is
for, by how long a byte takes to go back and forth between two vCPUs. It covers
a vCPU that waits with WFE letting another one run on its CPU, by how long it
takes to interrupt all other vCPUs from one that shares its CPU. It also covers
a dom0 with more vCPUs than Xen has CPUs: Credit2 has to tell the CPUs when a
vCPU starts to wait, and to give it one whose vCPU only spins. A crash or a
failed assertion there fails the case, and so does a boot in which no vCPU had
to wait. A vCPU that has to wait for the end of another one's spin does not, as
every spin ends by itself. The cases boot the debug build, on the QEMU built for
`spcr-pci-uart`, as Ubuntu's never traps a WFE.

What the boots do not reach:

- Graviton's console as Graviton wires it: three buses down behind a PCI
  switch. QEMU's sits directly below a root port, with its decoding wired on,
  so nothing dom0 does to the UART itself can cut Xen's console off. QEMU's
  slot stays powered when pciehp takes the port, so the case checks the port's
  hotplug capability in dom0's log. The boot checks what dom0 reads from the
  UART's page, not how the handlers there are laid out; `tools/tests/spcr`
  covers that and the decisions.
- Graviton's PCI layout: a host bridge on segment 1 (Graviton3) or 3
  (Graviton4), described in an SSDT, whose firmware BARs Linux keeps. QEMU's
  host bridge is on segment 0, in the DSDT.
- What only many cores or much memory reach.
- The GIC redistributor layout and the memory map of Graviton firmware.
- vPCI, which needs an IOMMU: no build has the SMMUv3 driver, and QEMU's
  SMMUv3 offers only stage-1 translation unless told otherwise.
- A guest with a PCI device passed through: the builds with PCI passthrough
  boot only dom0.
- Xen's own PCI scan and the host bridge it emulates for dom0 (`pci-scan`),
  which only a boot with a device tree runs.
- x86.

## XTF tests

The `xtf` job in `.github/workflows/build.yml` runs on every pull request and
every push to an `edera/**` branch. It boots the shipped x86_64 build with
`.github/xtf/run-x86_64.sh` in a Fedora container, with one XTF test as dom0. QEMU emulates the CPU,
SVM and nested paging included, so an `hvm64` test runs as a PVH dom0 with
HAP, and a `pv64` test as a PV dom0. XTF is cloned at the commit the script
pins. A run fails when the test does not print a successful verdict.

Each directory in `.github/xtf/tests` is a test in XTF's layout. The job's
matrix names each test and environment that runs; a directory the matrix does
not name never runs. `gnttab-copy-ops` covers how `GNTTABOP_copy` reads its
array of operations and writes each status: an array across a page boundary,
a copy that overwrites a later operation, and, on `hvm64`, a copy that
rewrites the page table entry mapping the array. Its last `hvm64` case fails
when Xen does not keep the array's page translated across the operations.

What the tests do not reach: Intel VT-x and EPT, since QEMU emulates SVM, an
HVM or PVH domU, and anything that needs more than one domain.

## Build configurations

`automation/gitlab-ci/` describes the build matrix upstream uses: architectures,
compilers, and config variations. The first question for most changes is which
of those configurations compiles the changed code at all. A change under an
architecture or a config symbol outside the built set is unexercised even where
the pipeline does run.

`automation/scripts/build-test.sh` and the containerised build helpers under
`automation/scripts/containerize` are how a build configuration is reproduced
locally.

## Smoke tests

`automation/scripts/` holds the boot tests, and naming the right one is usually
the most useful thing a coverage review can do:

- `qemu-smoke-dom0-arm64.sh`, `qemu-smoke-dom0-arm32.sh` — boot with a dom0.
- `qemu-smoke-dom0less-arm64.sh`, `qemu-smoke-dom0less-arm32.sh` — dom0less.
- `qemu-alpine-x86_64.sh`, `qubes-x86_64.sh` — x86 boot paths.
- `qemu-smoke-ppc64le.sh`, `qemu-smoke-riscv64.sh` — the other ports.
- `qemu-xtf.sh` — XTF, for guest-visible hypervisor behaviour.
- `run-tools-tests` — the tools test suite.
- `xilinx-smoke-*.sh` — hardware-specific boots.

These boot a hypervisor and check it gets somewhere. They are coarse, and that
is the point: they catch a hypervisor that does not come up, which is the
failure mode most worth catching automatically.

## Static analysis

`automation/eclair_analysis/` holds the MISRA configuration and its recorded
deviations. A new deviation is a suppression and should say why.

The Coverity workflow runs on a schedule against the branch, not against pull
requests.

## Nightly upstream rebase

`.github/workflows/upstream-rebase.yml` replays the downstream series onto
upstream `staging-4.22` and builds the hypervisor for x86, arm64 defconfig and
arm64 with PCI passthrough before it moves `edera/4.22`. It runs only on nights
when upstream has new commits. It is the first build of a merged change on top
of those commits, and it happens after merge: a change that only breaks with
them stops the next rebase rather than failing its own pull request. It does
not build the tools.

`.github/workflows/upstream-rebase-selftest.yml` runs the tests for
`verify-upstream-rebase.sh` and `report-needs-decision.sh` on pull requests
that change the rebase machinery.

## The review checks themselves

`.github/workflows/pr-review.yml` runs the two advisory review checks,
including this one, through the shared workflow in `edera-dev/actions`. They
build, lint and test nothing this repository ships. Never count them as
coverage for a change.

## What nothing checks

- Behaviour that only appears under a guest doing something specific. XTF is the
  place for that, and coverage there is selective.
- Error and unwinding paths. Almost nothing exercises the failure path of a
  hypercall.
- Anything under a configuration the build matrix does not include.

## Where a gap usually is

- The changed code is not compiled by any configuration that gets built.
- The change alters a boot path that no smoke script boots — a different
  firmware interface, a different guest layout, a platform variation.
- The change adds an error path that nothing reaches.
- A guest-visible behaviour change with no XTF case.
