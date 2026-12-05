#!/bin/sh
set -eu

if [ "$#" -ne 3 ]; then
    echo "usage: sh build.sh EXTRA_INPUTS ORIGINAL_BUILD NEW_OUTPUT_DIRECTORY" >&2
    exit 2
fi

fixture=$(CDPATH= cd "$(dirname "$0")" && pwd -P)
repo=$(CDPATH= cd "$fixture/../../../.." && pwd -P)
inputs=$(CDPATH= cd "$1" && pwd -P)
original=$(CDPATH= cd "$2" && pwd -P)
parent=$(CDPATH= cd "$(dirname "$3")" && pwd -P)
root="$parent/$(basename "$3")"
case "$root" in
    "$repo"|"$repo"/*) echo "Use an output directory outside the repository." >&2; exit 2 ;;
esac

jdk=/opt/homebrew/opt/openjdk@21/bin
for arch in i686 x86_64; do
    [ "$("$arch-w64-mingw32-gcc" -dumpfullversion)" = 16.2.0 ]
    [ "$("$arch-w64-mingw32-g++" -dumpfullversion)" = 16.2.0 ]
done
"$jdk/java" -version 2>&1 | grep -q 'version "21.0.13.1"'
(cd "$inputs" && shasum -a256 -c "$fixture/source-sha256.txt")
# Use the unmodified, verified release extracted by the original build.
poi="$original/poi-bin-5.2.3"
test -f "$poi/poi-5.2.3.jar"
mkdir "$root"
mkdir "$root/artifacts" "$root/logs" "$root/classes" "$root/java-home" "$root/java-tmp" "$root/licenses"
for arch in i686 x86_64; do
    (
        cd "$inputs/ms/ChooseFont"
        "$arch-w64-mingw32-g++" -O2 -DUNICODE -D_UNICODE -mwindows -Wl,--no-insert-timestamp \
            ChooseFont.cpp -lcomdlg32 -lgdi32 -o "$root/artifacts/$arch-choosefont.exe"
    ) >"$root/logs/$arch-choosefont.log" 2>&1
    for sample in input/mouseinfo tallmenu; do
        case "$sample" in
            input/mouseinfo) name=mouseinfo; base=MousInfo; rc=MousInfo.Rc ;;
            tallmenu) name=tallmenu; base=tallmenu; rc=tallmenu.rc ;;
        esac
        (
            cd "$inputs/ms/$sample"
            "$arch-w64-mingw32-windres" -O coff -i "$rc" -o "$root/$arch-$name.res.o"
            "$arch-w64-mingw32-gcc" -std=gnu17 -O2 -mwindows -Wl,--no-insert-timestamp \
                "$base.c" "$root/$arch-$name.res.o" -lcomctl32 -lgdi32 -o "$root/artifacts/$arch-$name.exe"
        ) >"$root/logs/$arch-$name.log" 2>&1
    done
done

classpath="$poi/poi-5.2.3.jar:$poi/poi-ooxml-5.2.3.jar:$poi/poi-ooxml-full-5.2.3.jar:$poi/lib/*:$poi/ooxml-lib/*"
for name in SimpleTable SimpleDocumentWithHeader BetterHeaderFooterExample HeaderFooterTable Tutorial1 Tutorial2 Tutorial3 Tutorial4; do
    case "$name" in
        Tutorial*) sub=xslf; pkg=org.apache.poi.examples.xslf ;;
        *) sub=xwpf; pkg=org.apache.poi.examples.xwpf.usermodel ;;
    esac
    dir="$root/$name"
    mkdir "$dir"
    (
        "$jdk/javac" -proc:none -encoding UTF-8 -cp "$classpath" -d "$root/classes" "$inputs/poi/$sub/$name.java"
        cd "$dir"
        "$jdk/java" -Djava.awt.headless=true -Duser.home="$root/java-home" \
            -Djava.io.tmpdir="$root/java-tmp" -Duser.language=en -Duser.country=US \
            -Duser.timezone=UTC -cp "$root/classes:$classpath" "$pkg.$name"
    ) >"$root/logs/$name.log" 2>&1
    find "$dir" -maxdepth 1 -type f \( -name '*.docx' -o -name '*.pptx' \) -exec cp {} "$root/artifacts/" \;
done
cp "$original/licenses/Microsoft-LICENSE" "$root/licenses/"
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
assert len(rows) == 16
(root / "manifest.tsv").write_text("\n".join(rows) + "\n")
PY
