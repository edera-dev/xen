# A vCPU that waits for another one with WFE has to let it run if both share a
# CPU. If it didn't, the scheduler would leave the CPU to it for the 100ms of the
# rate limit.
#
# dom0's vCPUs are pinned, each to the next CPU, so the fourth of them shares the
# first one's.
xen_options+=' maxcpus=3 dom0_max_vcpus=4 sched_ratelimit_us=100000'

expect+=('^xenqa: pass vwfi\.wfe_yields')

dom0() {
    # Prints how long 20 writes to a sysctl take, in hundredths of a second. For
    # each, Linux patches its own code, interrupts all other vCPUs, and waits with
    # WFE until they have answered. $1 is the CPU mask of the process that writes.
    writes() {
        start=$(awk '{ print int($1 * 100) }' /proc/uptime)
        # shellcheck disable=SC2016 # the inner shell expands $0
        taskset "$1" sh -ec 'for _ in $(seq 10); do echo 1 >"$0"; echo 0 >"$0"; done' \
            /proc/sys/kernel/sched_schedstats &&
            echo $(($(awk '{ print int($1 * 100) }' /proc/uptime) - start))
    }

    # A vCPU that kept its CPU would take 100ms longer for each write, 2s in all.
    if alone=$(writes 2) && shared=$(writes 1) && [ $((shared - alone)) -lt 100 ]; then
        echo "xenqa: pass vwfi.wfe_yields"
    else
        echo "xenqa: fail vwfi.wfe_yields"
    fi
    echo "vwfi: 20 writes took ${alone}0ms on a vCPU with its own CPU, ${shared}0ms on one that shares it"
}
