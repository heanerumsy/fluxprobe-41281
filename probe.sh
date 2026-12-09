#!/bin/sh
set +e
echo "=== P41299_RENDER_START utc=$(date -u 2>/dev/null) ==="
echo "--- id/ns ---"; id; echo pid=$$ ppid=$PPID; readlink /proc/self/ns/user /proc/self/ns/net /proc/self/ns/mnt /proc/self/ns/pid /proc/self/ns/cgroup 2>&1
echo "--- cgroup ---"; cat /proc/self/cgroup 2>&1
echo "--- host ---"; hostname; uname -a
echo "--- env ---"; env | sort
echo "--- tcp listen ---"; for f in /proc/net/tcp /proc/net/tcp6; do awk 'NR>1 && $4=="0A"{print FILENAME" "$2" inode="$10}' $f 2>/dev/null; done
echo "--- curl 4274 ---"; for u in http://localhost:4274 http://127.0.0.1:4274 http://localhost:4274/token; do echo "## GET $u"; curl -s -m3 -i $u 2>&1 | head -12; done
echo "--- secrets ---"; for p in /run/secrets /var/run/secrets /run/secrets/vivid-oidc /var/run/secrets/vivid-oidc /run/vivid-rpc /mnt/secrets; do echo "## $p"; ls -la $p 2>&1 | head -20; done
echo "--- proc1 ---"; tr '\0' ' ' < /proc/1/cmdline 2>&1; echo; ls -la /proc/1/root 2>&1 | head -15
echo "--- mountinfo filtered ---"; grep -iE 'secret|oidc|token|vivid|projected|cloud' /proc/self/mountinfo 2>&1 | head -30
echo "--- cloud/git ownership ---"; stat -c '%u:%g %n' /cloud /cloud/project /cloud/project/.git /cloud/project/.git/config /cloud/project/index.qmd 2>&1; cat /cloud/project/.git/config 2>&1; tail -3 /cloud/project/.git/logs/HEAD 2>&1
echo "=== P41299_READBACK_TMP (/tmp/vivid-blender/probe_dep.txt) ==="
cat /tmp/vivid-blender/probe_dep.txt 2>&1 | head -300
echo "=== P41299_READBACK_CLOUD (/cloud/probe_dep.txt) ==="
cat /cloud/probe_dep.txt 2>&1 | head -300
echo "=== P41299_R_PROFILE_MARKER ==="
cat /tmp/vivid-blender/probe_R.txt /cloud/probe_R.txt 2>&1 | head -20
echo "=== P41299_RENDER_END ==="
