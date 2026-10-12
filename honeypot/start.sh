#!/bin/sh
mount -t proc proc /jail/proc
crond -b -l 8
/usr/sbin/sshd -D -e