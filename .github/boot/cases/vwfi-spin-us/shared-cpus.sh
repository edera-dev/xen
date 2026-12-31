# dom0 has more vCPUs than Xen has CPUs, so Xen has to give a CPU whose vCPU only
# spins to another one that needs it. It must do so without a crash or a failed
# assertion, and dom0's jobs must end.
#
# Xen leaves a CPU unused for that, as Linux warns about a vCPU that ACPI doesn't
# describe.
#
# An interrupt takes far longer to arrive in QEMU than on hardware. Within the
# default 500us, hardly any would find a vCPU that still spins.
xen_options+=' maxcpus=3 dom0_max_vcpus=4 dom0_vcpus_pin=off vwfi-spin-us=10000'

expect+=(
    '^xenqa: pass vwfi\.jobs_end'
    '^xenqa: pass vwfi\.vcpus_waited'
)

# For ten seconds, one job never sleeps. The others are pairs that pass bytes
# through a pipe one at a time, so that each keeps waiting for an interrupt from
# its partner.
dom0() {
    # To Linux, the time that a vCPU was ready to run without a CPU is stolen. So
    # is the time before it first ran, which is why one reading isn't enough.
    stolen() {
        awk '/^cpu /{ print $9 }' /proc/stat
    }

    timeout 10 dd if=/dev/zero of=/dev/null bs=1 status=none &
    for _ in 1 2 3; do
        timeout 10 dd if=/dev/zero bs=1 status=none |
            dd of=/dev/null bs=1 status=none &
    done
    sleep 2
    before=$(stolen)
    wait
    echo "xenqa: pass vwfi.jobs_end"

    waited=$(($(stolen) - before))
    echo "vwfi: vCPUs waited for a CPU for ${waited}0 ms"
    if [ "$waited" -ge 100 ]; then
        echo "xenqa: pass vwfi.vcpus_waited"
    else
        echo "xenqa: fail vwfi.vcpus_waited"
    fi
}
