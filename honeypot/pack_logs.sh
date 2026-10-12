#!/bin/sh
mksquashfs /jail/root /jail/tmp /app/shared_logs/jail_snapshot.sqsh -noappend -comp xz > /dev/null 2>&1