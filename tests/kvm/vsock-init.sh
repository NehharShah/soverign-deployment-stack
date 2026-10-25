#!/bin/busybox sh
# Test instrumentation only. The entire guest remains untrusted.
set -eu
/bin/busybox mount -t proc proc /proc
/bin/busybox mount -t sysfs sysfs /sys
printf 'SOVEREIGN_010_INVENTORY_BEGIN\n'
for entry in /sys/class/net/*; do
    [ -e "$entry" ] && printf 'net:%s\n' "${entry##*/}"
done
for entry in /sys/class/block/*; do
    [ -e "$entry" ] && printf 'block:%s\n' "${entry##*/}"
done
for entry in /sys/bus/virtio/devices/*; do
    [ -e "$entry" ] && printf 'virtio:%s\n' "$(/bin/busybox cat "$entry/device")"
done
printf 'SOVEREIGN_010_READY\n'
exec /bin/vsock-fixture
