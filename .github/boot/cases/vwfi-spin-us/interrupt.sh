# An interrupt has to end the spin of the vCPU that it is for. If it didn't, the
# vCPU would keep waiting until the spin is over.
xen_options+=' vwfi-spin-us=10000'

expect+=('^xenqa: pass vwfi\.interrupt_ends_spin')

dom0() {
    # Prints how long a byte takes to go back and forth between two processes
    # 2000 times, in hundredths of a second. $1 and $2 are their CPU masks.
    round_trips() {
        start=$(awk '{ print int($1 * 100) }' /proc/uptime)
        taskset "$1" dd bs=1 status=none <ping >pong &
        taskset "$2" sh -c 'echo; exec dd bs=1 count=2000 status=none' >ping <pong
        wait
        echo $(($(awk '{ print int($1 * 100) }' /proc/uptime) - start))
    }

    # Only processes on different vCPUs need an interrupt to wake each other. The
    # time on one vCPU shows how fast QEMU runs.
    mkfifo ping pong
    one=$(round_trips 1 1)
    two=$(round_trips 1 2)
    echo "vwfi: 2000 round trips took ${one}0ms on one vCPU, ${two}0ms between two"
    if [ "$two" -lt $((5 * one)) ]; then
        echo "xenqa: pass vwfi.interrupt_ends_spin"
    else
        echo "xenqa: fail vwfi.interrupt_ends_spin"
    fi
}
