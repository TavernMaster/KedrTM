#!/bin/sh
# Fixed loopback-only guest. Never uses the operator's SSH config or keys.
set -eu
tr -d '\r' | ssh -F /dev/null -i /tmp/lab-key -o BatchMode=yes \
    -o StrictHostKeyChecking=no -o UserKnownHostsFile=/tmp/lab-hosts \
    -o ConnectTimeout=15 -p 22222 root@127.0.0.1 sh
