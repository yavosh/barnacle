# Ordinary MinGW executable controls

These controls are unmodified, unpacked compiler outputs.
Do not execute the binaries for scan qualification.

The corpus uses three small C programs:

- A console receipt program that calculates and prints a total.
- A Windows GUI program that displays an ordinary receipt dialog.
- A DLL that exports two unsigned arithmetic functions.

Build each program for i686 and x86_64, with `-O0` and `-O2`.
The 12 files include six PE32 and six PE32+ images.

## Build

Use `i686-w64-mingw32-gcc` and `x86_64-w64-mingw32-gcc`, both GCC 16.2.0.
The recorded Homebrew MinGW build uses GNU ld 2.47.20260726 for both architectures.
The script requires a new output directory outside the repository.

```sh
sh tests/fixtures/ordinary-pe/build.sh /tmp/barnacle-ordinary-pe
```

The script uses normal console, GUI, and shared-library linking.
It disables PE timestamp insertion and uses relative output names for reproducible builds.
It does not pack, strip, or postprocess the binaries.
The [manifest](manifest.tsv) records the exact byte lengths and SHA-256 hashes.
The test rejects different artifacts.
Two independent builds produced identical bytes for all 12 files.

## Run the signed-feed qualification

Use the pinned Debian clamd package and the two verified archive generations.
The test checks the manifest before scanning.
It compares exact internal verdicts and prints aggregate counters only.

```sh
BARNACLE_ORDINARY_PE_DIR=/tmp/barnacle-ordinary-pe \
BARNACLE_CVD_DIR=/path/to/28187-snapshot \
BARNACLE_LATER_DAILY_CVD=/path/to/28197/daily.cvd \
cargo test --release --locked --features qualification --bin barnacle \
  daemon::engine::tests::feed_differential::ordinary_pe::signed_ordinary_pe_qualification \
  -- --exact --ignored --nocapture
```
