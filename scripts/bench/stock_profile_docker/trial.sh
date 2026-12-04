#!/bin/bash
set -euo pipefail
if [ "$#" != 4 ]; then
  echo 'usage: trial.sh OUTPUT_DIR PROFILE 1|4 1|2|3' >&2
  exit 2
fi
root=$(cd "$1" && pwd)
read -r image architecture < "$root/results/image.txt"
[ "$architecture" = arm64 ]
cpu=0
profile=$2
concurrency=$3
rep=$4
case "$concurrency" in 1|4) ;; *) exit 2 ;; esac
case "$rep" in 1|2|3) ;; *) exit 2 ;; esac
daemon=/usr/sbin/clamd
scanner_args=(--entrypoint sh)
case "$profile" in
  full) mode=full; source="$root/inputs/db" ;;
  ready-stock|ready-barnacle)
    mode=ready; source="$root/inputs/db"; [ "$concurrency" = 1 ]
    [ -x "$root/bin/barnacle" ]
    scanner_args+=(--mount "type=bind,source=$root/bin/barnacle,target=/bench/barnacle,readonly")
    if [ "$profile" = ready-barnacle ]; then daemon=/bench/barnacle; fi ;;
  idle-stock|idle-barnacle)
    mode=idle-reload; source="$root/inputs/before"; [ "$concurrency" = 1 ]
    [ -x "$root/bin/barnacle" ]
    scanner_args+=(--mount "type=bind,source=$root/bin/barnacle,target=/bench/barnacle,readonly")
    if [ "$profile" = idle-barnacle ]; then daemon=/bench/barnacle; fi ;;
  all|base|omit-section|omit-logical|omit-body|omit-whole|omit-other)
    mode=ready; source="$root/inputs/selected/$profile"; [ "$concurrency" = 1 ] ;;
  *) exit 2 ;;
esac
label="$profile-$concurrency-$rep"
trial="$root/trials/$label"
mkdir "$trial" "$trial/db"
# Separate APFS clones/unique inodes for each trial. This does NOT flush the
# shared OrbStack VM or host page cache, and does not reproduce VM disk reads.
for path in "$source"/*; do
  case "$path" in */SHA256SUMS) continue ;; esac
  cp -c "$path" "$trial/db/" 2>/dev/null || cp "$path" "$trial/db/"
done
verify() {
  printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c >/dev/null
}
if [ "$mode" = idle-reload ]; then
  mkdir "$trial/replacement"
  printf 'private trial\n' > "$trial/disposable-reload"
  cp -c "$root/inputs/replacement/daily.cvd" "$trial/replacement/" 2>/dev/null || cp "$root/inputs/replacement/daily.cvd" "$trial/replacement/"
  verify 0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365 "$trial/db/main.cvd"
  verify 423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b "$trial/db/daily.cvd"
  verify 6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb "$trial/db/bytecode.cvd"
  verify 10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8 "$trial/replacement/daily.cvd"
fi
name="barnacle-stock-refresh-$$-$label-$(date +%s)"
volume="$name-control"
if docker volume inspect "$volume" >/dev/null 2>&1; then
  echo "refusing to reuse existing volume $volume" >&2
  exit 1
fi
container_created=0
volume_created=0
cleanup() {
  if [ "$container_created" = 1 ]; then docker rm -f "$name" >/dev/null || true; fi
  if [ "$volume_created" = 1 ]; then docker volume rm "$volume" >/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT TERM
# A unique Linux-native volume avoids relying on shared host filesystem FIFOs
# or sockets. It is removed only after both disposable containers exit.
docker volume create "$volume" >/dev/null
volume_created=1
id=$(docker run -d --name "$name" --network none \
  --memory=1536m --memory-swap=1536m --cpuset-cpus="$cpu" \
  "${scanner_args[@]}" \
  --mount "type=volume,source=$volume,target=/control" \
  --mount "type=bind,source=$trial/db,target=/var/lib/clamav,readonly" \
  --mount "type=bind,source=$root/clamd.conf,target=/bench-config/clamd.conf,readonly" \
  "$image" -ec '
    install -d -o clamav -g clamav /control/socket
    mkfifo /control/start.fifo /control/log.fifo
    : > /control/waiting
    read -r token < /control/start.fifo
    test "$token" = start
    exec stdbuf -oL -eL "$1" --config-file /bench-config/clamd.conf >/control/log.fifo 2>&1
  ' sh "$daemon")
container_created=1
# All benchmark counters link to the real scanner cgroup except cgroup.procs.
# The latter is only the unchanged Rust driver's writable start mailbox.
# Docker has already assigned the actual scanner to its own cgroup.
driver_args=(--entrypoint sh)
if [ "$mode" = idle-reload ]; then
  input=/trial
  driver_args+=(--mount "type=bind,source=$trial,target=/trial")
else
  input=/inputs/corpus
  driver_args+=(--mount "type=bind,source=$root/inputs/corpus,target=/inputs/corpus,readonly")
fi
if ! docker run --rm --network none --cgroupns host --cpuset-cpus="$cpu" \
  --memory=512m --memory-swap=512m "${driver_args[@]}" \
  --mount "type=volume,source=$volume,target=/control" \
  --mount "type=bind,source=$root/bin,target=/bench,readonly" \
  --mount "type=bind,source=$root/clamd-trigger,target=/usr/sbin/clamd,readonly" \
  --mount "type=bind,source=$root/clamd.conf,target=/bench-config/clamd.conf,readonly" \
  "$image" -ec '
    id=$1; mode=$2; concurrency=$3; cpu=$4; input=$5
    group=/sys/fs/cgroup/docker/$id
    own=/sys/fs/cgroup$(sed -n "s/^0:://p" /proc/self/cgroup)
    test "$group" != "$own"
    test "$(cat "$group/memory.max")" = 1610612736
    test "$(cat "$group/memory.swap.max")" = 0
    test "$(cat "$group/cpuset.cpus.effective")" = "$cpu"
    test "$(cat "$own/memory.max")" = 536870912
    test "$(cat "$own/memory.swap.max")" = 0
    test "$(cat "$own/cpuset.cpus.effective")" = "$cpu"
    {
      printf "kernel=%s architecture=%s\n" "$(uname -r)" "$(uname -m)"
      printf "scanner_group=%s driver_group=%s\n" "$group" "$own"
      for dir in "$group" "$own"; do
        for key in memory.max memory.high memory.swap.max cpuset.cpus.effective; do
          printf "%s/%s=%s\n" "$dir" "$key" "$(cat "$dir/$key")"
        done
      done
    } >&2
    mkdir /tmp/scanner-counters
    for key in memory.current memory.peak memory.stat io.stat; do
      ln -s "$group/$key" "/tmp/scanner-counters/$key"
    done
    : > /tmp/scanner-counters/cgroup.procs
    i=0
    while [ ! -e /control/waiting ]; do
      i=$((i+1)); [ "$i" -lt 200 ] || exit 1; sleep 0.05
    done
    exec /bench/stock_profile "$mode" /bench-config/clamd.conf /control/socket/clamd.ctl \
      /tmp/scanner-counters "$input" "$concurrency"
  ' sh "$id" "$mode" "$concurrency" "$cpu" "$input" > "$trial/report.json" 2> "$trial/driver.stderr"; then
  docker logs "$name" > "$trial/scanner.stderr" 2>&1 || true
  docker inspect "$name" --format 'status={{.State.Status}} exit={{.State.ExitCode}} oom_killed={{.State.OOMKilled}}' > "$trial/scanner-status.txt" || true
  if [ "$mode" = idle-reload ]; then
    printf '%s failed; private logs retained\n' "$label" >&2
  else
    cat "$trial/driver.stderr" >&2
  fi
  cat "$trial/scanner-status.txt" >&2
  exit 1
fi
python3 - "$trial/report.json" "$mode" "$concurrency" "$profile" <<'PY'
import json, pathlib, sys
path, mode, concurrency, profile = sys.argv[1:]
report = json.loads(pathlib.Path(path).read_text())
assert report['mode'] == mode and report['package'] == '1.4.3+dfsg-1'
assert report['concurrency'] == int(concurrency)
assert report['version'].startswith('ClamAV 1.4.3')
if profile in ('ready-stock', 'ready-barnacle'):
    assert report['version'] == 'ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026', report['version']
    assert report['passes'] == {}
if mode == 'idle-reload':
    assert report['version'] == 'ClamAV 1.4.3/28187/Wed Nov 18 06:28:39 2026', report['version']
    assert report['activated_version'] == 'ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026'
    assert report['passes'] == {}
    assert report['reload_sample_count'] > 1
    assert set(report['stages']) == {'before_start','ready','reload_begin','reload_active_peak','reload_activation','reload_settled'}
if mode == 'full':
    assert report['version'].startswith('ClamAV 1.4.3/28197/'), report['version']
    assert report['corpus_sha256'] == 'ceb040d353d99e018381733c3331f2cffe2f4f8489e400865823d562aaad199d'
    assert all(report['passes'][name]['requests'] == 4096 for name in ('cold', 'warm', 'reload'))
    assert report['passes']['reload']['activation_observed'] is True
    assert report['passes']['reload']['requests_at_activation'] < 4096
PY
if [ "$mode" = idle-reload ]; then
  verify 10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8 "$trial/db/daily.cvd"
  verify 0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365 "$trial/db/main.cvd"
  verify 6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb "$trial/db/bytecode.cvd"
  [ ! -e "$trial/replacement/daily.cvd" ]
fi
cp "$trial/report.json" "$root/results/$label.json"
printf '%s complete\n' "$label"
