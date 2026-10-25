#!/bin/sh
set -eu
mkdir -p /run/sshd
mkdir -p /app/runtime
mkdir -p /app/shared_logs/sessions

ssh-keygen -A
/usr/sbin/sshd -t
exec /usr/sbin/sshd -D -e