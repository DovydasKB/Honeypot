#!/bin/sh
printf '{"time":"%s","ip":"%s","port":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "${SOCAT_PEERADDR:-unknown}" \
    "${SOCAT_PEERPORT:-0}" \
    >> /app/proxy_logs/ips.jsonl

exec socat STDIO TCP:honeypot_app:2222