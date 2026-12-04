#!/bin/bash
set -euo pipefail
if [ "$#" != 2 ]; then
  echo 'usage: run-series.sh OUTPUT_DIR full|diagnostic|ready-pair|idle-pair' >&2
  exit 2
fi
script_dir=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$1" && pwd)
case "$2" in
  idle-pair)
    for rep in 1 2 3; do
      if [ "$rep" = 2 ]; then order='idle-barnacle idle-stock'; else order='idle-stock idle-barnacle'; fi
      for profile in $order; do "$script_dir/trial.sh" "$root" "$profile" 1 "$rep"; done
    done ;;
  ready-pair)
    for rep in 1 2 3; do
      if [ "$rep" = 2 ]; then order='ready-barnacle ready-stock'; else order='ready-stock ready-barnacle'; fi
      for profile in $order; do "$script_dir/trial.sh" "$root" "$profile" 1 "$rep"; done
    done ;;
  full)
    for rep in 1 2 3; do
      if [ "$rep" = 2 ]; then order='4 1'; else order='1 4'; fi
      for c in $order; do "$script_dir/trial.sh" "$root" full "$c" "$rep"; done
    done ;;
  diagnostic)
    profiles=(all base omit-section omit-logical omit-body omit-whole omit-other)
    for rep in 1 2 3; do
      for i in 0 1 2 3 4 5 6; do
        j=$(((i + rep - 1) % 7))
        "$script_dir/trial.sh" "$root" "${profiles[$j]}" 1 "$rep"
      done
    done ;;
  *) echo 'usage: run-series.sh OUTPUT_DIR full|diagnostic|ready-pair|idle-pair' >&2; exit 2 ;;
esac
