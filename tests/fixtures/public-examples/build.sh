#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: sh build.sh INPUT_DIRECTORY NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi
fixture=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo=$(CDPATH= cd "$fixture/../../.." && pwd -P)
inputs=$(CDPATH= cd "$1" && pwd -P)
parent=$(CDPATH= cd "$(dirname "$2")" && pwd -P)
root="$parent/$(basename "$2")"
case "$root" in
    "$repo"|"$repo"/*) echo "Use an output directory outside the repository." >&2; exit 2 ;;
esac

jdk=/opt/homebrew/opt/openjdk@21/bin
for arch in i686 x86_64; do
    [ "$("$arch-w64-mingw32-gcc" -dumpfullversion)" = 16.2.0 ]
done
"$jdk/java" -version 2>&1 | grep -q 'version "21.0.13.1"'
(cd "$inputs" && shasum -a256 -c "$fixture/source-sha256.txt")
archive="$inputs/downloads/poi-bin-5.2.3-20220909.tgz"
printf '%s  %s\n' '65088b73c29d33b9b6288769b99b21a329ff5c9c490dad22d17056f405e41be6a1f317cc110a9812487f9c0a925ce13ab184046ce4b31e0a88c16b6c9467bf06' "$archive" |
    shasum -a512 -c -

# The root must be new. All generated files and the public-key ring stay here.
mkdir "$root"
mkdir "$root/artifacts" "$root/logs" "$root/classes" "$root/generated" "$root/java-home" "$root/java-tmp"
mkdir -m 700 "$root/pgp"
gpg --batch --no-autostart --homedir "$root/pgp" --dearmor \
    --output "$root/pgp/public.gpg" "$inputs/downloads/KEYS" >"$root/logs/pgp-dearmor.log" 2>&1
gpgv --homedir "$root/pgp" --keyring "$root/pgp/public.gpg" --status-fd 1 \
    "$archive.asc" "$archive" >"$root/logs/pgp-verify.log" 2>&1
grep -q '^\[GNUPG:\] VALIDSIG 6BA4DA8B1C88A49428A29C3D0C69C1EF41181E13 ' "$root/logs/pgp-verify.log"

while read -r digest path; do
    case "$path" in
        ms/*)
            mkdir -p "$root/$(dirname "$path")"
            cp "$inputs/$path" "$root/$path"
            ;;
    esac
done <"$fixture/source-sha256.txt"
tar -xzf "$archive" -C "$root"
# Match the current Win32 DLGPROC return type. Leave the fetched source untouched.
python3 - "$root/ms/property/Property.c" <<'PY'
from pathlib import Path
from sys import argv
p = Path(argv[1])
contents = p.read_bytes()
for name in (b"ButtonsDlgProc", b"ComboDlgProc"):
    before = b"LRESULT CALLBACK " + name
    assert contents.count(before) == 2
    contents = contents.replace(before, b"INT_PTR CALLBACK " + name)
p.write_bytes(contents)
PY

for arch in i686 x86_64; do
    for sample in vlistvw rebar property; do
        case "$sample" in
            vlistvw) base=VListVw ;;
            rebar) base=Rebar ;;
            property) base=Property ;;
        esac
        (
            cd "$root/ms/$sample"
            "$arch-w64-mingw32-windres" -O coff -i "$base.Rc" -o "$root/$arch-$sample.res.o"
            "$arch-w64-mingw32-gcc" -std=gnu17 -O2 -mwindows -Wl,--no-insert-timestamp \
                "$base.c" "$root/$arch-$sample.res.o" -lcomctl32 -lgdi32 \
                -o "$root/artifacts/$arch-$sample.exe"
        ) >"$root/logs/$arch-$sample-build.log" 2>&1
    done
done

poi="$root/poi-bin-5.2.3"
classpath="$poi/poi-5.2.3.jar:$poi/poi-ooxml-5.2.3.jar:$poi/poi-ooxml-full-5.2.3.jar:$poi/lib/*:$poi/ooxml-lib/*"
"$jdk/javac" -proc:none -encoding UTF-8 -cp "$classpath" -d "$root/classes" \
    "$inputs/poi/ss/AligningCells.java" "$inputs/poi/ss/BusinessPlan.java" \
    "$inputs/poi/ss/CalendarDemo.java" "$inputs/poi/ss/ConditionalFormats.java" \
    "$inputs/poi/ss/LoanCalculator.java" "$inputs/poi/ss/TimesheetDemo.java" \
    "$inputs/poi/xwpf/SimpleDocument.java"

run() {
    name=$1; package=$2; file=$3; shift 3
    dir="$root/generated/$name"
    mkdir "$dir"
    (
        cd "$dir"
        "$jdk/java" -Djava.awt.headless=true -Duser.home="$root/java-home" \
            -Djava.io.tmpdir="$root/java-tmp" -Duser.language=en -Duser.country=US \
            -Duser.timezone=UTC -cp "$root/classes:$classpath" "$package" "$@"
    ) >"$root/logs/$name.log" 2>&1
    cp "$dir/$file" "$root/artifacts/$file"
}
for format in xlsx xls; do
    if [ "$format" = xls ]; then set -- -xls; else set --; fi
    run "businessplan-$format" org.apache.poi.examples.ss.BusinessPlan "businessplan.$format" "$@"
    run "loan-$format" org.apache.poi.examples.ss.LoanCalculator "loan-calculator.$format" "$@"
    run "timesheet-$format" org.apache.poi.examples.ss.TimesheetDemo "timesheet.$format" "$@"
    run "conditions-$format" org.apache.poi.examples.ss.ConditionalFormats "cf-poi.$format" "$@"
    run "calendar-$format" org.apache.poi.examples.ss.CalendarDemo "calendar.$format" "-$format" 2026
done
run align org.apache.poi.examples.ss.AligningCells ss-example-align.xlsx
run document org.apache.poi.examples.xwpf.usermodel.SimpleDocument simple.docx

mkdir "$root/licenses"
cp "$inputs/ms/LICENSE" "$root/licenses/Microsoft-LICENSE"
cp "$poi/LICENSE" "$root/licenses/Apache-POI-LICENSE"
cp "$poi/NOTICE" "$root/licenses/Apache-POI-NOTICE"
python3 - "$root" <<'PY'
from hashlib import sha256
from pathlib import Path
from sys import argv
root = Path(argv[1])
rows = ["file\tbytes\tsha256"]
for path in sorted((root / "artifacts").iterdir()):
    data = path.read_bytes()
    rows.append(f"{path.name}\t{len(data)}\t{sha256(data).hexdigest()}")
assert len(rows) == 19
(root / "manifest.tsv").write_text("\n".join(rows) + "\n")
PY
