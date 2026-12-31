# Graviton4 with two sockets, each its own NUMA node.
# shellcheck source=/dev/null
. "$HERE/machines/graviton4.sh"
sockets=2

# Xen gives each socket's memory a node of its own, and does not schedule the
# CPUs of both sockets from one run queue.
expect+=(
    '^\(XEN\) NUMA: Node 0 PXM 0 \[0000000040000000, '
    '^\(XEN\) NUMA: Node 1 PXM 1 \[0000000080000000, '
    '^\(XEN\) Adding cpu 1 to runqueue 0'
    '^\(XEN\) Adding cpu 2 to runqueue 1'
    'smp: Brought up 2 nodes, '
)
