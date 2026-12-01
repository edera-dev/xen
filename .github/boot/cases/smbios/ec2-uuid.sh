# Xen passes the firmware's SMBIOS 3.x tables to dom0, which reads the system
# UUID from them. QEMU's firmware publishes the UUID given here.
uuid=ec2a1b2c-3d4e-5f60-7182-93a4b5c6d7e8
devices+=(-uuid "$uuid")

expect+=("^product_uuid: $uuid")

dom0() {
    echo "product_uuid: $(cat /sys/class/dmi/id/product_uuid)"
}
