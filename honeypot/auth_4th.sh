#!/bin/sh
DIR="/run/pam_attempts"
mkdir -p "$DIR"
KEY=$(printf '%s' "${PAM_RHOST:-global}" | tr -cd 'a-zA-Z0-9._-')
FILE="$DIR/$KEY"
COUNT=0
[ -f "$FILE" ] && COUNT=$(cat "$FILE")
COUNT=$((COUNT + 1))
if [ "$COUNT" -ge 4 ]; then
    rm -f "$FILE"
    exit 0
else
    echo "$COUNT" > "$FILE"
    exit 1
fi