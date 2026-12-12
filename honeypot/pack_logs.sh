#!/bin/sh
set -eu

set -- ${SSH_CONNECTION:-}
IP=${1:-unknown}
ID="$(date -u +%Y-%m-%d_%H-%M-%S)_$$"

JAIL="/app/runtime/$ID"
LOG="/app/shared_logs/sessions/$ID"

mkdir -p "$JAIL" "$LOG"
chmod 700 "$LOG"

printf '{"session_id":"%s","ip":"%s","started":"%s"}\n' \
    "$ID" "$IP" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    > "$LOG/connection.json"

cp -a /jail/. "$JAIL/"
rm -f "$JAIL/root/.ash_history"
export HISTFILE=/dev/null HISTSIZE=0

inotifywait -m -r -q \
    -e open,modify,create,delete,move \
    --timefmt '%Y-%m-%dT%H:%M:%SZ' \
    --format '%T %e %w%f' \
    "$JAIL" > "$LOG/files.log" \
    2> "$LOG/errors.log" &

WATCH=$!

STATUS=0

script -q -f -e \
    -I "$LOG/input.bin" \
    -O "$LOG/terminal.log" \
    -T "$LOG/timing.log" \
    -c "setpriv --reuid=1000 --regid=1000 --clear-groups --bounding-set=-all --no-new-privs unshare -U -r chroot '$JAIL' /bin/ash -l" \
    || STATUS=$?

kill "$WATCH" 2>/dev/null || true
wait "$WATCH" 2>/dev/null || true

tr '\r' '\n' < "$LOG/input.bin" \
    | sed '/^[[:space:]]*$/d' \
    > "$LOG/commands.log"

grep -Ei '/root/backups/|/etc/shadow|/etc/passwd' \
    "$LOG/files.log" > "$LOG/triggers.log" || true

grep -Ei 'sudo|wget|curl|nc |nmap|rm -rf' \
    "$LOG/commands.log" >> "$LOG/triggers.log" || true

printf 'finished=%s\nexit_code=%s\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$STATUS" \
    > "$LOG/session_end.txt"
if mksquashfs "$JAIL/root" "$JAIL/tmp" \
    "$LOG/files.sqsh" \
    -noappend -comp xz -no-progress -exit-on-error \
    > "$LOG/archive.log" 2>&1
then
    touch "$LOG/.done"
else
    echo "SquashFS snapshot failed" >> "$LOG/errors.log"
fi

rm -rf -- "$JAIL"
exit "$STATUS"