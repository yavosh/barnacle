# UPX fixtures

`ledger.c` is a harmless console program. It prints one ledger line and counts its digits.
`rich.c` is a harmless GUI program. It loads a string resource, reads the user name, and writes a debug message.
`rich.rc` adds a string table and a version resource.
Debian 13 (arm64) built and packed the fixtures with these tools:

- gcc-mingw-w64-i686 14.2.0-17+27
- binutils-mingw-w64-i686 for `windres`
- upx-ucl 4.2.4-1.1

```sh
i686-w64-mingw32-gcc -O2 -s ledger.c -o ledger.exe
for method in nrv2b nrv2d nrv2e lzma; do
  upx -q -9 --$method ledger.exe -o ledger-$method.exe
done
i686-w64-mingw32-gcc -O2 -s -shared ledger.c -o ledger.dll
upx -q -9 --nrv2b ledger.dll -o ledger-dll-nrv2b.dll
x86_64-w64-mingw32-gcc -O2 -s ledger.c -o ledger64.exe
upx -q -9 --nrv2b ledger64.exe -o ledger64-nrv2b.exe
i686-w64-mingw32-windres rich.rc -O coff -o rich.res
i686-w64-mingw32-gcc -O2 -s -mwindows -o rich.exe rich.c rich.res -ladvapi32 -luser32
upx -q -9 --nrv2b -o rich-nrv2b.exe rich.exe
```

| File | Contents | SHA-256 |
| --- | --- | --- |
| `ledger.c` | Source | `79a6bd1718e44cfa23c5cb40cb3cf6ae73819aa44aca012a85b8439ad0ccf824` |
| `ledger.exe` | Unpacked PE32 | `aef1e9c96f20b2f6f5d39f119ec25359e81fec221948ca835834186d9d90c788` |
| `ledger-nrv2b.exe` | PE32, NRV2B | `44b99e7106b7f70c42e985bb161b022d19ebea430156cdbc3a9b021644a36a4e` |
| `ledger-nrv2d.exe` | PE32, NRV2D | `38d6ddf9188bc92d0575ab5583b7e35af6e703385e04e500c15b9b9795e5bd49` |
| `ledger-nrv2e.exe` | PE32, NRV2E | `db132424e2244f0695cb2f321a7cc7b9858386e21439396cb902a3e69f27f14d` |
| `ledger-lzma.exe` | PE32, LZMA | `1976971122153658f312e6a84a4be16d0094bee677e1a316bc18c0903f07f11c` |
| `ledger-dll-nrv2b.dll` | PE32 DLL, NRV2B | `91c0cd77958f0eca56115611bab64ab210cb881ff6673d21182f3c52ee7b1ecc` |
| `ledger64-nrv2b.exe` | PE32+, NRV2B | `ae6ce6854d7e0c4870804523eaf74559eff8eff3cafb51d86f9a10308f4a8ed9` |
| `ledger-nrv2d-steered.exe` | Crafted PE32, NRV2D stream followed by an NRV2B tail | `1b9914196d6c6000b974c756d375c396b1d484e7b02accac6a511c06e7e4018d` |
| `rich.c` | Source | `7964edc327af91bbb4107b6b59951f0e290752af005e0127b90bfd6d65119ad9` |
| `rich.rc` | Resource script | `c8651d8e75e9b16bedf3f4724e07cc3736510ba676c0a2f53fc5288da06c03e1` |
| `rich-nrv2b.exe` | PE32 GUI program with `.rsrc`, NRV2B | `8661966383999f6cccb7e5840104fc41429e85c19f3094dead5747087fd4a35b` |

The tests compare Barnacle with Debian clamav-daemon 1.4.3+dfsg-1.
Each scan uses the default clamd options with `DisableCache yes`.
Limit cases add `AlertExceedsMax yes` and one of `MaxFileSize`, `MaxScanSize`, `MaxRecursion`, or `MaxFiles`.
One case sets `ScanPE no`. [Effective clamd options](../../../docs/compatibility/clamd-options.txt)

Stock unpacks the three NRV ledger executables to the same 69,632-byte image.
Its MD5 is `52bd7b6f5b3a2c728c73c46d48c1ac51`. Stock does not unpack the LZMA, DLL, or PE32+ fixtures.
Stock unpacks `rich-nrv2b.exe` to a 73,728-byte image with MD5 `698e5c674981701552d61d76f56f6bff`.
Its UPX0 and UPX1 sections are 0xd000 and 0x6000 bytes. So `MaxFileSize` must be at least 0x13000.
The tests also patch the ledger section sizes to 0xc001 and 0x5401 to check stock's rounding.
A review script built `ledger-nrv2d-steered.exe` from the decompressed ledger data, with its last 16 bytes set to zero.
The script is not in the repository.
Its NRV2D stream decodes to that data within the declared sizes.
NRV2B reads the same stream without error. A tail after the declared stream, still inside UPX1, leads NRV2B to a second PE header and an end marker.
Stock decodes the file with NRV2B. Its child is 69,632 bytes with MD5 `96528825d91d01f6cbcd99b0c341b6fd`.
[Comparisons](../../object_upx.rs)

## Compare MSVC and Delphi builds

Compiler qualification is pending for [issue #25](https://github.com/yavosh/barnacle/issues/25).
The MinGW control uses the three packed NRV ledger files and `rich-nrv2b.exe`.
It cannot establish MSVC or Delphi support.

Use a new private build directory outside the checkout.
Copy `ledger.c`, `rich.c`, `rich.rc`, `ledger.dpr`, and `rich.dpr` into it.
Do not run the Windows executables.
Record the compiler and linker versions, Windows SDK version, command lines, and SHA-256 digests of the four original executables.
Keep the build records with the fixtures.

Run these commands in the MSVC x86 Native Tools Command Prompt.

```bat
cl /std:c11 /O2 /MT /Femsvc-ledger.exe ledger.c /link /SUBSYSTEM:CONSOLE
rc /fo rich.res rich.rc
cl /std:c11 /O2 /MT /Femsvc-rich.exe rich.c rich.res advapi32.lib user32.lib /link /SUBSYSTEM:WINDOWS
```

Use the RAD Studio command prompt in the same directory with the Win32 compiler and `Winapi.Windows` unit.
The Delphi programs print a ledger line and send an inventory message to the debugger.

```bat
dcc32 -B ledger.dpr
ren ledger.exe delphi-ledger.exe
dcc32 -B rich.dpr
ren rich.exe delphi-rich.exe
```

Transfer the four executables to an empty private directory on Debian 13 arm64.
Use `upx-ucl 4.2.4-1.1` to pack the files there.

```sh
for compiler in msvc delphi; do
  for program in ledger rich; do
    base="$compiler-$program"
    for method in nrv2b nrv2d nrv2e; do
      upx -q -9 "--$method" "$base.exe" -o "$base-$method.exe" || exit 1
    done
  done
done
```

Run the [comparisons](../../object_upx/compilers.rs) as an ordinary user from the repository root.
Use Debian `clamav`, `clamav-daemon`, and `libclamav12` version `1.4.3+dfsg-1`.

```sh
cargo test --locked --test object_upx compilers::mingw_control -- --ignored --nocapture
BARNACLE_UPX_COMPILER_DIR=/path/to/private/directory \
  cargo test --locked --test object_upx compilers::windows_compilers -- --ignored --nocapture
```

The test checks the PE32 subsystem, UPX version, and compression method.
If the version label starts anywhere except 16 bytes before UPX1, the test stops before comparing stock children.
It rejects duplicate packed inputs across the 12 cases.
Verify each input against the build records before attributing results to a compiler.
Record the tested Barnacle revision and the test output with the build records.

For extraction, stock `clamscan` disables caching and loads only `00000000000000000000000000000000:6:Upx.Unrelated`.
The test compares the single retained child byte for byte with Barnacle's direct child.
It reports both SHA-256 digests and the exact local hash rule for each stock child.
Both daemons load only that rule, with default options and `DisableCache yes`.
The default scan must report `Upx.Unpacked.UNOFFICIAL`.
With `ScanPE no`, stock must return OK and Barnacle must report incomplete coverage.

Limit cases set `AlertExceedsMax yes` and change one limit at a time.
The test rounds each of the first two section sizes up to 4,096 bytes and adds them.
It checks that sum for `MaxFileSize` and adds the packed size for `MaxScanSize`.
Both daemons must report the child at each boundary and the corresponding limit one byte below.
The test also checks `MaxFiles` at 1 and 2, and `MaxRecursion` at 1.

## Replay upstream executables

This separate comparison covers Inno Setup 6.4.2 and 7-Zip 24.09.
It records the current differences from stock and leaves MSVC and Delphi qualification pending.
Each executable has three UPX 4.2.4 variants, one each for NRV2B, NRV2D, and NRV2E.
Their version labels start 37 bytes before UPX1. The MinGW control uses 16 bytes.

### Upstream inputs

Use the original 32-bit Windows release files in a private directory outside the checkout.
Verify each download against the recorded SHA-256 digest.
Extract only the listed files. Do not execute the installers or the Windows programs.

| Release | Console | GUI | Archive SHA-256 |
| --- | --- | --- | --- |
| [Python 3.11.9](https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-win32.zip) | `python.exe` | `pythonw.exe` | `daf24de7fb3b173e94e56a201d3f38dfedebbdc7ed1925f7aeb8ed588e2b4189` |
| [Inno Setup 6.4.2](https://github.com/jrsoftware/issrc/releases/tag/is-6_4_2) | `ISCC.exe` | `Compil32.exe` | `238e2cf82c212a3879a050e02d787283c54bcb72d5cb6070830942de56627d5b` |
| [7-Zip 24.09](https://github.com/ip7z/7zip/releases/tag/24.09) | `7z.exe` | `7zFM.exe` | `e35e4374100b52e697e002859aefdd5533bcbf4118e5d2210fae6de318947c41` |

Both Python launchers report linker version 14.38.
Debian arm64 `upx-ucl 4.2.4-1.1` rejected both with NRV2B, NRV2D and NRV2E at level 9.
Each attempt returned `NotCompressibleException` and exit code 1. No packed file existed for a daemon comparison.

[Inno Setup reports Delphi 12.1](https://jrsoftware.org/files/is6-whatsnew.htm).
Its [build script](https://github.com/jrsoftware/issrc/blob/is-6_4_2/compile.bat) invokes `dcc32` for both programs.
Extract `app/ISCC.exe` and `app/Compil32.exe` from `innosetup-6.4.2.exe`.
The comparison used [innoextract revision f1fe6f8](https://github.com/itai-delphos/innoextract/commit/f1fe6f8da13e0e60aa0010afc2428c549c26aca0).
Debian innoextract 1.9 could not read this installer.

Extract the two supplemental controls from `7z2409.exe` with 7-Zip.
Both report linker version 6.0. The [build guide](https://github.com/ip7z/7zip/blob/24.09/DOC/readme.txt) lists multiple compilers.
These controls do not establish the exact MSVC version or build options.

Place the six extracted files in one directory and run the following command there.
Use a fresh output directory for each run. Check the six Python failures for `NotCompressibleException`.

```sh
mkdir packed || exit 1
for method in nrv2b nrv2d nrv2e; do
  for program in python pythonw; do
    out="packed/$program-$method.exe"
    upx-ucl -9 "--$method" "$program.exe" -o "$out" >"$out.log" 2>&1 && exit 1
    test "$?" -eq 1 && test ! -e "$out" && grep -q NotCompressibleException "$out.log" || exit 1
  done
  for program in ISCC Compil32 7z 7zFM; do
    upx-ucl -9 "--$method" "$program.exe" -o "packed/$program-$method.exe" || exit 1
  done
done
```

### Reproduce the comparison

The comparison used Barnacle `dc7c04a` on Debian 13 arm64.
The [manifest](upstream.csv) pins each packed file, stock child, and buffer size.
Use the same pinned Debian packages, local rules, and scan options as the compiler comparison.
Run the replay from the repository root with all 12 packed files in one private directory.

```sh
BARNACLE_UPX_UPSTREAM_DIR=/path/to/private/directory/packed \
  cargo test --locked --test object_upx compilers::upstream_replay -- --ignored --nocapture
```

| Original program | Stock child size (bytes) | Default stock findings | Default Barnacle incomplete replies |
| --- | ---: | ---: | ---: |
| `7z.exe` | 376,832 | 3 | 3 |
| `7zFM.exe` | 626,688 | 3 | 3 |
| `Compil32.exe` | 4,251,648 | 3 | 3 |
| `ISCC.exe` | 970,752 | 3 | 3 |

Stock rebuilt the same child for all three variants of each program.
Barnacle exposed no direct child to the matcher for any of the 12 inputs.
The replay checks these differences explicitly. A passing replay does not establish parity.

Across 108 paired scans, Barnacle matched 22 stock limit alerts and returned 86 incomplete replies.
The two daemons agreed one byte below the file and scan size boundaries for 11 inputs.
Barnacle returned incomplete for both size alerts on `ISCC-nrv2e.exe`.
Stock reported the child at both size boundaries and with `MaxFiles 2`.
Stock reported limit alerts with `MaxFiles 1` and `MaxRecursion 1`, and OK with `ScanPE no`.
Barnacle returned incomplete in each of those profiles.

## Provenance

The Barnacle decoders and image rebuild come from the NRV2B, NRV2D, and NRV2E bit-stream format.
They also follow stock's observed output: `clamscan --debug` logs and files kept with `--leave-temps`.
The authors did not consult ClamAV, UCL, or UPX source code.
