#!/bin/sh
set -eu
cp /lab/id_ed25519 /tmp/lab-key
chmod 600 /tmp/lab-key
exec qemu-system-aarch64 -machine virt -cpu cortex-a53 -smp 1 -m 512 -nographic \
    -chardev socket,id=console,path=/tmp/kedrtm-console.sock,server=on,wait=off,logfile=/lab/console.log \
    -serial chardev:console -monitor none \
    -kernel /lab/openwrt-25.12.6-armsr-armv8-generic-kernel.bin \
    -append 'console=ttyAMA0 root=/dev/vda rootwait rw' \
    -drive file=/lab/rootfs.img,format=raw,if=virtio \
    -netdev user,id=lab,hostfwd=tcp:127.0.0.1:22222-10.0.2.15:22,hostfwd=tcp:0.0.0.0:10080-10.0.2.15:80 \
    -device virtio-net-pci,netdev=lab \
    -netdev user,id=wan,net=10.0.3.0/24 \
    -device virtio-net-pci,netdev=wan
