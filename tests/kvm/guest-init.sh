#!/bin/busybox sh
# Controlled boot fixture only; not the production guest image from issue #12.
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
    [ -e "$entry" ] && printf 'virtio:%s\n' "${entry##*/}"
done
printf 'SOVEREIGN_010_READY\n'
while :; do /bin/busybox sleep 3600; done
