# Ordinary compiled PE control

`rich.exe.gz` contains the uncompressed Windows PE32 program from [rich.c](../upx/rich.c) and [rich.rc](../upx/rich.rc).
The program is a harmless receipt GUI with a resource section and ordinary library imports.
It complements the existing console ledger PE in the signed-bytecode-only corpus.
No packer or signature-specific input construction is involved. The tests never execute the PE.

Build it with i686 MinGW GCC 16.2.0 and GNU windres 2.47.20260726.
Use a scratch directory:

```sh
fixture_dir=$(mktemp -d)
cp tests/fixtures/upx/rich.c tests/fixtures/upx/rich.rc "$fixture_dir"
cd "$fixture_dir"
i686-w64-mingw32-windres rich.rc -O coff -o rich.res
i686-w64-mingw32-gcc -O2 -s -mwindows -Wl,--no-insert-timestamp -o rich.exe rich.c rich.res -ladvapi32 -luser32
gzip -n -c rich.exe > rich.exe.gz
```

| File | SHA-256 |
| --- | --- |
| `rich.exe` | `440e40babd8f9ea28e683b0a72d59c440e63305be2e2b34291440450653501e7` |
| `rich.exe.gz` | `a34951c38ae120daeab365000a8817f700634a80827b336bf40630a1ee702573` |

The archive contains 14,848 uncompressed bytes.
