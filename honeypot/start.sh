#!/bin/sh
set -eu
mkdir -p /run/sshd
mkdir -p /app/runtime
mkdir -p /app/shared_logs/sessions
mkdir -p /run/pam_attempts

ssh-keygen -A
/usr/sbin/sshd.pam -t
exec /usr/sbin/sshd.pam -D -e