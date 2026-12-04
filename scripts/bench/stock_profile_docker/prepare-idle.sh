#!/bin/bash
set -euo pipefail
if [ "$#" != 5 ]; then
  echo 'usage: prepare-idle.sh IMAGE LINUX_RELEASE_DIR INITIAL_SNAPSHOT NEXT_DAILY_CVD NEW_OUTPUT_DIR' >&2
  exit 2
fi
script_dir=$(cd "$(dirname "$0")" && pwd)
image=$(docker image inspect "$1" --format '{{.Id}}')
[ "$(docker image inspect "$image" --format '{{.Architecture}}')" = arm64 ]
release=$2
snapshot=$3
next=$4
mkdir "$5"
root=$(cd "$5" && pwd)
mkdir "$root/bin" "$root/inputs" "$root/inputs/before" "$root/inputs/replacement" "$root/trials" "$root/results"
cp "$release/barnacle" "$release/examples/stock_profile" "$root/bin/"
cp "$script_dir/clamd.conf" "$script_dir/clamd-trigger" "$root/"
cp -L "$snapshot/main.cvd" "$snapshot/daily.cvd" "$snapshot/bytecode.cvd" "$root/inputs/before/"
cp -L "$next" "$root/inputs/replacement/daily.cvd"
verify() {
  printf '%s  %s\n' "$1" "$2" | shasum -a 256 -c
}
verify 0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365 "$root/inputs/before/main.cvd"
verify 423f7774182bfbc82b50c7796c68a93f8b1817ef7ebbc88d7def444bc2c8f35b "$root/inputs/before/daily.cvd"
verify 6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb "$root/inputs/before/bytecode.cvd"
verify 10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8 "$root/inputs/replacement/daily.cvd"
docker run --rm --network none --entrypoint sh \
  --mount "type=bind,source=$root/inputs/before,target=/before,readonly" \
  --mount "type=bind,source=$root/inputs/replacement,target=/replacement,readonly" \
  "$image" -ec '
    test "$(dpkg-query -W -f="\${Version}" clamav-daemon)" = 1.4.3+dfsg-1
    for path in /before/main.cvd /before/daily.cvd /before/bytecode.cvd /replacement/daily.cvd; do sigtool --info "$path"; done
  ' > "$root/results/archive-verification.txt"
[ "$(grep -c '^Verification OK\.$' "$root/results/archive-verification.txt")" = 4 ]
shasum -a 256 "$root/bin/barnacle" "$root/bin/stock_profile" "$root/clamd.conf" > "$root/results/benchmark-inputs.sha256"
docker image inspect "$image" --format '{{.Id}} {{.Architecture}}' > "$root/results/image.txt"
docker info --format 'cgroup={{.CgroupVersion}} driver={{.CgroupDriver}} guest_vcpus={{.NCPU}} guest_memory_bytes={{.MemTotal}}' > "$root/results/docker-platform.txt"
