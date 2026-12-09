#!/bin/sh
set +e
echo "=== P41305_RENDER_START utc=$(date -u 2>/dev/null) ==="
id; hostname
echo "--- readback_cloud_json ---"
head -c 60000 /cloud/probe_dep.json 2>&1
echo ""
echo "--- listen_now ---"
for f in /proc/net/tcp /proc/net/tcp6; do awk 'NR>1 && $4=="0A"{print FILENAME" "$2" inode="$10}' $f 2>/dev/null; done
echo "=== P41305_RENDER_END ==="
