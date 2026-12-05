#!/bin/sh
set -eu

if [ "$#" -ne 1 ]; then
    echo "usage: sh build.sh NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
source_dir=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo_dir=$(CDPATH= cd "$source_dir/../../.." && pwd -P)
output_parent=$(CDPATH= cd "$(dirname "$1")" && pwd -P)
output_dir="$output_parent/$(basename "$1")"
case "$output_dir" in
    "$repo_dir"|"$repo_dir"/*) echo "Use an output directory outside the repository." >&2; exit 2 ;;
esac

for arch in i686 x86_64; do
    compiler="$arch-w64-mingw32-gcc"
    [ "$("$compiler" -dumpfullversion)" = 16.2.0 ]
done

# mkdir intentionally fails if the output directory already exists.
mkdir "$output_dir"
cd "$output_dir"
for arch in i686 x86_64; do
    compiler="$arch-w64-mingw32-gcc"
    for opt in O0 O2; do
        "$compiler" -std=c17 -Wall -Wextra "-$opt" -Wl,--no-insert-timestamp \
            "$source_dir/console.c" -o "$arch-$opt-console.exe"
        "$compiler" -std=c17 -Wall -Wextra "-$opt" -Wl,--no-insert-timestamp -mwindows \
            "$source_dir/dialog.c" -o "$arch-$opt-dialog.exe"
        "$compiler" -std=c17 -Wall -Wextra "-$opt" -Wl,--no-insert-timestamp -shared \
            "$source_dir/library.c" -o "$arch-$opt-library.dll"
    done
done
