# Test corpora for scanner compatibility

| Corpus | Contents and use |
| --- | --- |
| ClamAV test files and EICAR | Harmless detection fixtures. The ClamAV package covers executables, documents, mail, and archives. EICAR adds a plain marker and single and nested ZIP files. Use these files to compare verdicts and signature names. [Debian ClamAV file list](https://packages.debian.org/trixie/all/clamav-testfiles/filelist) · [EICAR](https://www.eicar.org/download-anti-malware-testfile/) |
| Govdocs1 | Nearly one million real files. Start with a published 1,000-file subset for throughput and file-format coverage. The publisher reports malware in the collection. Use known-clean fixtures to measure false positives. [Digital Corpora](https://digitalcorpora.org/corpora/file-corpora/files/) |
| SOREL-20M | About 10 million disarmed Windows malware samples. Use the samples for content matching. Modified headers change the whole-file hashes, so compare against the modified bytes. [SOREL-20M paper](https://arxiv.org/abs/2012.07634) · [Dataset FAQ](https://github.com/sophos/SOREL-20M#frequently-asked-questions) |
| EMBER2024 | Hashes, file sizes, features, and labels for more than 3.2 million files. Some records include exploited-vulnerability tags. Use the published metadata for digest lookups. File scans require the original bytes. [EMBER2024 paper](https://arxiv.org/html/2506.05074v1#S3) |
| UNSAFE-DOCS | Malformed PDFs and other formats for parser evaluation. Use these files to measure parser errors, timeouts, and limits. [Digital Corpora](https://digitalcorpora.org/corpora/file-corpora/unsafe-docs-cc-main-2021-31-unsafe/) |
| NIST SARD and Juliet | Source programs with documented weaknesses. Use these examples for source-code vulnerability analysis. [NIST SARD](https://www.nist.gov/itl/csd/secure-systems-and-applications/samate/software-assurance-reference-dataset-sard) · [NIST test suites](https://samate.nist.gov/SARD/test-suites/) |

## Fetch the pinned Debian corpus

Use an isolated Debian 13 arm64 guest or container. Fetch and extract the package to a new directory outside the checkout.
The package contains 44 input files. Debian ships the RAR fixtures in a separate package. [Debian package page](https://packages.debian.org/trixie/clamav-testfiles) · [Debian Snapshot record](https://snapshot.debian.org/mr/binary/clamav-testfiles/1.4.6%2Bdfsg-1~deb13u1/binfiles)

```sh
corpus_root=$(mktemp -d)
package=clamav-testfiles_1.4.6+dfsg-1~deb13u1_all.deb
checksum=291ff1eca46ce306b7bed18826ee172428796ec4fc04758f37e4e69aed20722b
curl --fail --location --output "$corpus_root/$package" \
  https://snapshot.debian.org/file/3601a4c5ce3660f9c7742ea842b45b00eed0f587 &&
  printf '%s  %s\n' "$checksum" "$corpus_root/$package" | sha256sum --check &&
  dpkg-deb --extract "$corpus_root/$package" "$corpus_root"
```

## Score the two daemons

Run as an ordinary user with stock `clamav-daemon` at `1.4.3+dfsg-1`.
Set `snapshot_dir` to the [pinned signature archives](../whole-file-hashes.md#reproduce-the-pinned-generation).
From the repository root, build both executables and run the corpus comparison.

```sh
cargo build --locked --release --bin barnacle --example compat_oracle
target/release/examples/compat_oracle corpus "$snapshot_dir" target/release/barnacle \
  "$corpus_root/usr/share/clamav-testfiles" > "$corpus_root/clamav-testfiles-score.json"
```

The runner starts one daemon at a time with the same scan options and signature database.
It submits the same top-level regular files over a private Unix socket using `INSTREAM`.
It rejects individual files above 25 MiB. The runner records versions, configuration, file sizes, SHA-256 digests, and complete replies.

In `score.verdict_pairs`, rows are stock outcomes and columns are Barnacle outcomes.
Read `detected.error` as stock detected and Barnacle returned an error.
An incomplete scan counts as an error. Read the recorded reply for its reason.
`exact_reply_matches` counts identical replies, including identical errors.
`exact_signature_matches` counts detections that report the same signature name on both daemons.
Use stock's `detected` row total as the denominator for signature agreement.

The command reports scan disagreements in JSON and succeeds once both replays finish.
Setup failures, transport failures, and malformed replies exit unsuccessfully.
The report measures agreement with the pinned ClamAV profile on these fixtures. Use a labeled corpus to estimate malware detection accuracy.

## Recorded baseline

The December 11, 2026 run used Debian 13.7 arm64 in a container with one vCPU and 2 GiB of RAM.
Barnacle used revision `4cd8aa1`. Both daemons used daily database version 28187.

| Metric | Result |
| --- | ---: |
| Stock ClamAV detections | 44 of 44 |
| Barnacle incomplete scans | 44 of 44 |
| Exact signature matches | 0 of 44 |
| Exact reply matches | 0 of 44 |

Stock ClamAV reported `Clamav.Test.File-6` for every fixture.
Barnacle reported `Incomplete scan: unsupported detection coverage.` for every fixture.
The [per-file results](clamav-testfiles-results.json) record the inputs and both replies.
