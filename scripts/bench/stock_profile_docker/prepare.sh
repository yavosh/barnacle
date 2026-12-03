#!/bin/bash
set -euo pipefail
if [ "$#" != 5 ]; then
  echo 'usage: prepare.sh IMAGE EXAMPLE_BIN_DIR SNAPSHOT_DIR SELECT_PROFILE_DB_SH NEW_OUTPUT_DIR' >&2
  exit 2
fi
script_dir=$(cd "$(dirname "$0")" && pwd)
image=$(docker image inspect "$1" --format '{{.Id}}')
[ "$(docker image inspect "$image" --format '{{.Architecture}}')" = arm64 ]
bin_dir=$2
snapshot=$3
selector=$4
mkdir "$5"
root=$(cd "$5" && pwd)
mkdir "$root/bin" "$root/inputs" "$root/inputs/db" "$root/inputs/extracted" "$root/inputs/selected" "$root/trials" "$root/results"
cp "$bin_dir/stock_profile" "$bin_dir/hash_bench" "$root/bin/"
cp "$selector" "$root/bin/select_profile_db.sh"
cp "$script_dir/clamd.conf" "$script_dir/clamd-trigger" "$root/"
cp -L "$snapshot/main.cvd" "$snapshot/bytecode.cvd" "$snapshot/daily.cvd" "$root/inputs/db/"
cat <<'HASHES' > "$root/inputs/db/SHA256SUMS"
0b2182d229f46981ec8f535382222f7c9dfdd656b250ad47988b910a8d302365  main.cvd
10cace362f256252e103cf9f32ad2733fb6bdd8aaaa5ea3ae8d9a341c8a771a8  daily.cvd
6d4aa01f219e988060fc419f495d07f27e0cdf1a2cccc065971da922c76f7ffb  bytecode.cvd
HASHES
(cd "$root/inputs/db" && shasum -a 256 -c SHA256SUMS)
# The cached verified stock image supplies the same pinned package. No network.
docker run --rm --network none --entrypoint sh \
  --mount "type=bind,source=$root/inputs/db,target=/db,readonly" "$image" -ec '
    test "$(dpkg-query -W -f="\${Version}" clamav-daemon)" = 1.4.3+dfsg-1
    for name in main daily bytecode; do sigtool --info "/db/$name.cvd"; done
  ' > "$root/results/archive-verification.txt"
[ "$(grep -c '^Verification OK\.$' "$root/results/archive-verification.txt")" = 3 ]
# Use the original release Rust corpus generator; do not time preparation.
docker run --rm --network none --entrypoint /bench/hash_bench \
  --mount "type=bind,source=$root/bin,target=/bench,readonly" \
  --mount "type=bind,source=$root/inputs,target=/inputs" "$image" \
  prepare-files /inputs/corpus
printf '%s  %s\n' ceb040d353d99e018381733c3331f2cffe2f4f8489e400865823d562aaad199d "$root/inputs/corpus" | shasum -a 256 -c
[ "$(wc -c < "$root/inputs/corpus" | tr -d ' ')" = 352325632 ]
# Extract only ordinary named database members into the diagnostic input.
python3 - "$root/inputs" <<'PY'
import pathlib, shutil, sys, tarfile
root = pathlib.Path(sys.argv[1])
for name in ('main', 'daily'):
    with (root / 'db' / (name + '.cvd')).open('rb') as source:
        source.seek(512)
        with tarfile.open(fileobj=source, mode='r|gz') as archive:
            for member in archive:
                if member.name in ('COPYING', f'{name}.info'):
                    continue
                if (not member.isfile() or '/' in member.name or not member.name.startswith(name + '.')):
                    raise RuntimeError(f'unexpected database member: {member.name!r}')
                with archive.extractfile(member) as inp, (root / 'extracted' / member.name).open('xb') as out:
                    shutil.copyfileobj(inp, out, 65536)
shutil.copyfile(root / 'db' / 'bytecode.cvd', root / 'extracted' / 'bytecode.cvd')
PY
for profile in all base omit-section omit-logical omit-body omit-whole omit-other; do
  "$root/bin/select_profile_db.sh" "$root/inputs/extracted" "$root/inputs/selected/$profile" "$profile"
done
shasum -a 256 "$root/bin/stock_profile" "$root/bin/hash_bench" "$root/clamd.conf" > "$root/results/benchmark-inputs.sha256"
docker image inspect "$image" --format '{{.Id}} {{.Architecture}}' > "$root/results/image.txt"
docker info --format 'cgroup={{.CgroupVersion}} driver={{.CgroupDriver}} guest_vcpus={{.NCPU}} guest_memory_bytes={{.MemTotal}}' > "$root/results/docker-platform.txt"
