# Xen takes dom0's memory from the NUMA nodes in turn, and puts no piece under
# 128M below dom0's first bank. The first node is too small for that bank, so
# Xen refuses what it has, and must then try the other nodes. A dom0_mem that
# is not a power of two leaves small pieces to place.
#
# The allocator prefers scrubbed memory, which a refused piece is, and so could
# return that piece again. With one CPU, no other memory is scrubbed by then.
# shellcheck disable=SC2034 # run-arm64.sh reads both
sockets=4 node_mib=(128 896 512 512)
xen_options=${xen_options/dom0_mem=1G/dom0_mem=380M maxcpus=1}

expect+=('^\(XEN\) NUMA: Node 3 PXM 3 ')

check() {
    local mib=0 size
    while read -r size; do
        mib=$((mib + size))
    done < <(sed -n 's/^(XEN) BANK\[[0-9]*\] .* (\([0-9]*\)MB)$/\1/p' "$1")
    [ "$mib" -eq 380 ] || echo "dom0 has $mib MiB, not 380"
    # With a single node, there is no other one to try.
    grep -E 'Faking a node' "$1"
}
