# Clamd compatibility matrix

This matrix targets Debian 13 arm64, ClamAV 1.4.3+dfsg-1, and engine functionality level 213.
The daemon, libclamav12, clamdscan, clamav-base, and scanning utilities use that package revision.
The local and official profiles use the [same daemon configuration](compatibility/oracle.conf.in).
Each run creates a private directory and binds an available loopback port. [Replay instructions](compatibility/replay.md)

Stock clamd supplies the full-scan verdicts. The Barnacle daemon reports incomplete coverage as a scan error.
The [Stage 1 candidate](coverage-gates.md) remains experimental. Historical comparisons describe their original gate behavior.
The [document gate](document-stage-audit.md#immediate-findings-from-signed-generations) checks processing order on two pinned archive-only profiles.
It admits selected physical PDF streams, Office ZIP members, and compound document attachments or streams.
Only the [local text profile](coverage-gates.md#local-text-scope) can qualify for clean verdicts on verified releases.
Each profile tests the same fixtures against the stock daemon and Barnacle. [Daemon guide](daemon.md)

## Daemon and client coverage

| Surface | Verification and behavior |
| --- | --- |
| `PING`, `VERSION`, `VERSIONCOMMANDS` | The Rust oracle compares exact replies, database versions, and the advertised command order. |
| NUL, newline, and legacy frames | Check termination, fragmented commands, and disconnects using Unix sockets. |
| Unix and TCP | Compare loopback TCP and Unix stream submissions. Depot submits the same uploads over both transports. |
| `INSTREAM` | Compare raw frames and unmodified clamdscan. Exceeding the stream limit returns the stock size error. The final upload frame selects the generation for plain and session uploads. Unqualified misses return an explicit error. [Paired reload tests](../tests/daemon_runtime.rs) |
| `FILDES` | Run clamdscan with `--fdpass`. Rust socket tests verify descriptor ownership on success and rejection. |
| `SCAN`, `CONTSCAN`, `MULTISCAN`, `ALLMATCHSCAN` | Compare local detections and directory results. The all-match request returns an error while enumeration is incomplete. |
| `IDSESSION`, `END` | Check pipelined requests, numbered replies, session termination, and commands rejected inside a session. |
| `STATS`, `DETSTATS`, `DETSTATSCLEAR` | Check the stats frame and its terminator. The two legacy commands close the connection without a payload. |
| `SHUTDOWN`, `QUIT`, signals | Exercise both aliases, SIGHUP, SIGTERM, PID files, private socket cleanup, and a background launch. |
| `RELOAD`, SIGUSR2, timed self-check | Replace verified archives and local rules during service operation. Invalid updates retain the last validated generation. [Reload verification](benchmarks/database-reload.md) |
| Service startup | Exercise the packaged foreground flag and an inherited Unix listener with the real systemd socket launcher. |
| Timeouts and cancellation | Compare command read deadlines with stock. Disconnect a partial upload and verify a new client can connect. |

Use the pinned command table for legacy framing and command availability. Later releases can advertise different commands.
[ClamAV 1.4.3 command dispatch](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/clamd/session.c) · [Protocol guide](https://docs.clamav.net/manual/Usage/ClamdProtocol.html)

## Configuration coverage

The [effective option list](compatibility/clamd-options.txt) contains all 135 entries that the pinned `clamconf` reports for this profile.
It includes hidden development options, compatibility aliases, and settings consumed by the on-access client.
The list substitutes `/oracle` and port `3310` for the temporary directory and ephemeral port.
`disabled` is the vendor tool's rendering, including zero-valued numeric options.

Barnacle reads `/etc/clamav/clamd.conf` by default. The packaged service passes `--foreground=true`.
The CLI accepts `--help`, `--version`, `--foreground`, `--debug`, `--log`, `--config-file`, `--fail-if-cvd-older-than`, `--datadir`, and `--pid`.
CLI values override file settings. The first value wins for single-valued directives.
`TCPAddr` and `ExcludePath` accept multiple entries. Unsupported regular expressions fail during startup.

The Linux arm64 test used the unmodified Debian package configuration and one harmless local hash.
The test created the service directory `/run/clamav` with owner and group `clamav`.
Barnacle dropped privileges to that account and created the configured socket with mode `0666` and group `clamav`.
Stock `clamdscan --ping` returned `PONG`. A path scan reported the fixture signature and returned exit status 1.
`SIGTERM` stopped the daemon and removed the socket.

| Configuration area | Behavior |
| --- | --- |
| Endpoints and limits | Supports Unix and TCP listeners, socket ownership, octal permissions, stale-socket checks, and timeouts. Adjusts `MaxQueue` for `MaxThreads`, `MaxRecursion`, and the soft descriptor limit. |
| Idle sessions | With one worker, both daemons answered an independent client's ping while a session waited between commands. The session then resumed with its next request ID. |
| Database lifecycle | Validates the configured generation before listening. Supports explicit reload, `SIGUSR2`, and periodic `SelfCheck`. A failed reload preserves the active generation. |
| Logging | Supports a local log, size limits, rotation, and reopening on `SIGHUP`. Also supports local Unix syslog with `LogSyslog` and `LogFacility`. Enabling Prelude still fails during startup. |
| Engine settings | Accepts the Debian package values for incomplete scanner stages and lists these settings in the startup log. A hash miss alone cannot authorize a clean verdict. |
| Unsupported policy | Unknown directives, the sample `Example` marker, unsupported engine settings, and external `VirusEvent` commands prevent startup. |

Syslog uses the `clamd` identity with a process ID and the configured facility.
The default facility is `LOG_LOCAL6`. Facility names are case-sensitive and validated when syslog is enabled.
The pinned Linux tests capture ordinary daemon info messages on a private local socket.
They cover startup, receipt detection, and reload with and without a local log file.
The terminal failed database reload event uses `LOG_WARNING`, matching pinned stock.
The daemon keeps the active generation and continues serving scans.
Its local text log retains the existing reload-failure message.
Earlier stock database-load diagnostics and other message levels remain unqualified.
[Syslog tests](../tests/syslog_profile.rs)

`LogTime yes` prefixes local file messages with the stock ctime-style local timestamp and ` -> ` separator.
The timestamp uses English weekday and month names and a space-padded day.
Paired tests verify UTC and a fixed alternate child timezone.
`LogTime no` leaves the local message text unchanged.
The change does not affect syslog, stderr, or the rotation timestamp.
[LogTime tests](../tests/logtime_profile.rs)

The inventory includes obsolete aliases, development options, and on-access client settings.
The pinned parser accepts additional legacy directives, including `AllowSupplementaryGroups`, `ArchiveMaxFiles`, and `ScanOnAccess`.
These legacy spellings and alternate engine policies still need individual compatibility tests.
Full object scanning and bytecode execution have separate qualification tasks. [Object handling](https://github.com/yavosh/barnacle/issues/9) · [Bytecode](https://github.com/yavosh/barnacle/issues/4) · [Upstream options](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/common/optparser.c)

## Database coverage

All three archive signatures passed `sigtool --info`. Their header functionality level is 90.
The [pinned SHA-256 digests](whole-file-hashes.md#reproduce-the-pinned-generation) identify the exact input bytes.

| Archive | Generation | Signatures in header | File members |
| --- | ---: | ---: | ---: |
| main.cvd | 63 | 3,287,027 | 12 |
| daily.cvd | 28187 | 355,874 | 25 |
| bytecode.cvd | 339 | 80 | 87 |

These counts include one COPYING file per archive. Bytecode contains 85 CBC members. Member counts differ from header signature counts.
The local fixture profile uses harmless custom hashes. The official profile runs with the pinned generation.
Use each profile's recorded database digests when comparing results.

Local and verified file allowlists use exact or wildcard sizes and share the generation's signature ignores.
The pinned archives contain 996 MD5 and two SHA-256 exact-size records before ignores.
With the pinned archives loaded, a matching root allowlist hash suppresses the `MaxScanSize` alert.
A same-size file with a different digest still reports `Heuristics.Limits.Exceeded.MaxScanSize`.
An allowlisted file still counts toward traversal limits.
An ordinary miss still reports incomplete coverage.
Local SHA-1 and SHA-256 allowlist entries with size 2 match the Authenticode digest of a PE image.
If `MaxScanTime` expires with `AlertExceedsMax` disabled, Barnacle returns the incomplete-scan error.
With `AlertExceedsMax` enabled and no active allowlist, Barnacle reports `Heuristics.Limits.Exceeded.MaxScanTime`.
With an active allowlist and `AlertExceedsMax`, scan-time expiry returns the incomplete-scan error because allowlist precedence remains unqualified.

| Family and extensions | Archives containing these members | Coverage and next test |
| --- | --- | --- |
| Whole-file hashes, `.hdb .hsb` | main, daily | The offline matcher compares exact sizes, wildcards, miss behavior, duplicates, and competing names with stock. |
| OpenIOC file hashes, `.ioc` | none | Ordinary local XML documents supply size-independent MD5, SHA-1, and SHA-256 hashes. Paired tests cover stock names, nested ZIP members, ignores, allowlists, and competing matches. [OpenIOC tests](../tests/openioc_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| PUA-only hashes and rules, `.hdu .hsu .mdu .msu .ndu .ldu` | daily | Barnacle loads optional PUA rules when `DetectPUA` is enabled. Paired local tests cover category selection, signature formats, and precedence. [PUA tests](../tests/pua_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Ignore names and file allowlists, `.ign .ign2 .fp .sfp` | daily has all four. Main has `.fp .sfp`. | The verified generation loads file allowlists. Local tests cover suppression within a matching file and its descendants. [File allowlist tests](../tests/allowlist_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Extended patterns, `.ndb` | main, daily | 101,744 active rules compile. Raw object comparisons cover offsets, ranges, and match counts. [Body signature coverage](body-patterns.md) |
| Legacy content patterns, `.db` | none | Local `name=pattern` records use the generic body matcher. Paired tests cover literals, bounded gaps, ignored and disabled rows, and competing `.ndb` matches. [Legacy content tests](../tests/legacy_body_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Self-protection patterns, `.sdb` | none | Eligible local SDB records select the generation's early raw scan. Paired controls cover ordinary ZIP and HTML. Other parser interactions remain unqualified. [Self-protection tests](../tests/self_protection_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Local YARA literals, `.yar .yara` | none | Ordinary ASCII literals, optional ASCII `nocase`, and fixed hex-byte literals use the logical matcher. Paired tests cover prefix names, ignores, competing rules, and ZIP members. [YARA tests](../tests/yara_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Logical patterns, `.ldb` | main, daily | All 312,303 eligible logical records load from the pinned feed. Paired tests cover expressions, metadata, nested objects, and competing matches. [Logical signature coverage](body-patterns.md#local-logical-signatures) |
| PE section hashes, `.mdb .msb` | main, daily | Local scans check PE32 and PE32+ sections after raw matches and before PE overlay scans and bytecode hooks. The existing `ScanPE` option controls this stage. [Section hash tests](../tests/section_profile.rs) |
| PE import-table hashes, `.imp` | none | Local named PE32 imports use a separate MD5, SHA-1, and SHA-256 index. Paired controls cover exact sizes, wildcards, and scan precedence. Other import-table forms remain unqualified. [Import hash tests](../tests/import_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Container metadata, `.cdb` | main, daily | Stock loads 120 ZIP rules and 13 RAR rules after ignores. Paired tests cover ZIP header order, member positions, size ranges, and competing findings. [ZIP metadata tests](../tests/container_metadata_profile.rs) |
| Legacy container metadata, `.zmd .rmd` | none | Local legacy ZIP rules use the same metadata matcher and add exact member CRC checks. Paired tests use ordinary stored ZIPs and ZIPs with data descriptors. [Legacy metadata tests](../tests/container_metadata_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| PE certificates, `.crb` | main, daily | Barnacle loads 22 revocations and eight trust rules from the verified archives. Paired tests cover RSA signatures, certificate chains, revocation, legacy timestamps, tampering, and embedded PE scan scope. [Certificate tests](../tests/authenticode_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Signed Windows catalogs, `.cat` | none | Local catalogs can add PE and CAB digests. Paired tests cover trust, member order, tampering, and `DisableCertCheck`. [Catalog tests](../tests/catalog_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| PE icons, `.idb` | daily | Local icon-group rules use PE resources and preserve rule precedence. [PE icon comparisons](../tests/logical_pe_icons.rs) |
| URL rules, `.pdb .wdb .gdb` | daily has `.pdb .wdb`. `.gdb` is local. | The verified archive supplies 263 monitored hosts, 89 host-pair allow rules, and 96 regex allow rules. Paired mail fixtures also cover local SHA-256 URL hash rules. [Mail URL comparisons](../tests/phishing_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| File type magic, `.ftm` | daily | Barnacle loads 187 fixed file rules, 67 pattern rules, and two partition rules from the verified daily archive. Paired tests cover selected destinations and decoded children. [File type tests](../tests/file_magic_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Dynamic settings, `.cfg` | daily | The pinned archive keeps stock module defaults at functionality level 213. Barnacle supports overrides for ZIP and PDF parsing and PE import hashes. [Module settings](#dynamic-module-settings) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Bytecode, `.cbc` | bytecode | The daemon loads all 82 eligible modules from the pinned signed archive when bytecode is enabled. Paired controls cover generated children, limits, x86 decoding, PDF phases, and PE hook order. On synthesized inputs, Barnacle enters 76 of the 82 eligible modules and stock runs 79, with no disagreements. The same inputs show no disagreements with the complete signed feed on two daily generations. The Stage 1 candidate runs official matching. The clean-verdict gate requires an approved scope. [Bytecode requirements](bytecode.md) · [Trigger coverage](bytecode.md#synthesized-signed-trigger-coverage) · [#4](https://github.com/yavosh/barnacle/issues/4) |
| Local unsigned archives, `.cud` | none | Barnacle loads ordinary sigtool-generated local CUD archives containing HDB, HSB, and NDB members. Paired tests cover SHA-1 and SHA-256 exact and wildcard hashes, unofficial names, local rule competition, and generation replacement. [CUD tests](../tests/cud_profile.rs) · [#10](https://github.com/yavosh/barnacle/issues/10) |
| Generation metadata, `.info` | main, daily, bytecode | Authenticate CVD and CLD archives before activation. Paired tests cover startup, rollback, and reload between signed bytecode versions 339 and 19 with bytecode disabled in the historical profile. Paired reloads also cover daily v28187 to v28197 as a CVD and a FreshClam-generated CLD. [Reload verification](benchmarks/database-reload.md) [Update tests](../tests/verified_archive_updates.rs) · [#11](https://github.com/yavosh/barnacle/issues/11) |

OpenIOC support extracts hash text from ordinary UTF-8 documents with nested AND and OR indicators.
It uses recognized FileItem hash contexts or MD5, SHA-1, and SHA-256 content types.
Stock extracts these hashes independently, not as Boolean IOC expressions.
It does not apply signature ignore entries to these hashes.
Other non-hash items do not produce file signatures.
Barnacle bounds local documents at 16 MiB and 64 XML levels.
It rejects unqualified XML forms, invalid active digests, and archive IOC members.
It never fetches external XML references.

The pinned Debian build supports YARA.
Barnacle loads local rules with printable ASCII string literals and fixed hex-byte pairs.
ASCII text literals can use `nocase` for case-insensitive matching.
Hex literals accept ordinary whitespace and two-digit hexadecimal byte values and remain exact.
Rules support named string conditions or `all of them` and `any of them`.
Named conditions can combine strings with AND and OR and parentheses.
The loader accepts comments and checks ignores against the original rule identifier.
It reports findings with the stock `YARA.` prefix.
The loader bounds each database at 4 MiB, each literal at 4096 bytes, and each rule at 64 strings.
It rejects other modifiers and rule syntax, including escaped strings, metadata, includes, imports, and archive members.
This subset does not implement a general YARA interpreter.

Local CUD support uses the standard unsigned output from `sigtool`.
It checks payload MD5, manifest member sizes and SHA-256, and matching generation metadata.
These checks establish consistency, not authenticity.
CUD loading uses local unofficial rule names and separate unsigned provenance.
CUD cannot select the official database version or replace an official archive.
Barnacle rejects the reserved main, daily, and bytecode archive names.
It ignores local CUD sources with `OfficialDatabaseOnly` enabled.
It bounds the archive at 16 MiB compressed and 64 MiB expanded.
The HSB member uses the existing local whole-file hash parser.
Pinned stock comparisons cover exact and wildcard SHA-1 and SHA-256 records and exact-size precedence.
The tests also cover wrong sizes, local name ignores, MD5 allowlist hits, and immutable generation replacement.
A failed reload with an unsupported member keeps the active HDB and HSB rules.
The signed-feed comparison includes an HSB rule in each verified daily generation.
`OfficialDatabaseOnly yes` excludes that rule together with the rest of the local archive.
Other CUD member families remain unqualified and prevent activation.
Signed CVD and CLD verification remains unchanged.

The pinned loader also recognizes `.pwdb`.
The frozen official archives contain none of these members. Track local-format qualification under [#10](https://github.com/yavosh/barnacle/issues/10).
[ClamAV 1.4.3 database loader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/readdb.c) · [Signature formats](https://docs.clamav.net/manual/Signatures.html)

`IncludePUA` and `ExcludePUA` apply to the optional PUA files. Stock matches repeated categories as one ordered, contiguous sequence.
A `PUA.`-prefixed rule in an ordinary signature file remains eligible when `DetectPUA` is disabled.
With `HeuristicScanPrecedence` disabled, a strong finding can supersede a PUA finding.
Distinct deferred findings can produce an incomplete scan when stock has multiple possible verdict names.
Equal-position raw and logical pattern hits can produce an unsupported scan when their order could change the verdict.

Barnacle loads section hashes from the pinned official archives into a separate index.
It skips empty sections and sections larger than 1 GiB, following pinned ClamAV.
The experimental Stage 1 candidate runs official matching and keeps ordinary misses incomplete.
The section index uses resident memory. Full-daemon memory and throughput qualification remain open.

Import-table rules use hash-first records and allow wildcard sizes without a functionality-level field.
The PE32 import stage follows section hashes, overlay checks, and the `PE_ALL` hook.
It precedes native PE heuristics. `ScanPE` and the PE import module setting control it.
The pinned stock scanner does not reach this stage for PE32+.
Barnacle hashes bounded ordinary named imports.
Paired controls also cover ordinary dotted vendor DLL names with nonempty name components.
The pinned engine retains the full dotted library name in this qualified form.
Other name and import-table forms remain unqualified and return an incomplete scan when import rules are active.
Ordinal imports and unqualified library or function names are not supported.
[PE import hash tests](../tests/import_profile.rs)

ZIP metadata matches use the central and local headers before extraction.
When stock retries in physical ZIP order, Barnacle checks each local header before scanning its member.
The pinned `.cdb` loader ignores the reserved CRC and Res2 fields. Conditional ignores hash the signature name.
Legacy `.zmd` and `.rmd` records use exact member sizes and positions, with no functionality-level fields.
Nonzero legacy CRCs constrain the match. Zero and wildcard CRCs do not constrain it.
The stock loader validates the legacy compression-method and depth fields but does not use them when matching.
Conditional ignores hash the name token for legacy metadata, too.
Unqualified numeric and CRC encodings fail to load with located errors.
The same local legacy metadata and `.db` body controls match stock with daily v28187 and v28197 attached.
They compare metadata priority over body patterns, standalone body detections, and no-finding controls.
The historical comparison used a test-only matcher. The Stage 1 candidate tests use the normal production scan path.

```sh
BARNACLE_CVD_DIR="$snapshot_dir" BARNACLE_LATER_DAILY_CVD="$later_daily" cargo test --release --locked --bin barnacle stock_legacy_metadata_across_generations -- --ignored
```

The pinned Debian build has no UnRAR module, so its RAR rules produce no metadata findings.
Active rules for other containers or wildcard types return a load error until those metadata events are supported.

[ClamAV 1.4.3 ZIP scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/unzip.c) · [ClamAV 1.4.3 database loader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/readdb.c#L3101-L3257)

PE certificate checks run before raw PE signatures. A trusted image skips scanning for that image.
For `GeneralizedTime`, the pinned ClamAV parser can read a different year from the one encoded in the certificate.
Barnacle requires both date interpretations to pass before granting trust.
`DisableCertCheck` controls these checks, including Authenticode digest allowlists.
Barnacle authenticates local catalogs against the configured certificate rules before importing SHA-1 or SHA-256 digests.
Barnacle enrolls catalog certificates after signature verification. The pinned ClamAV parser can enroll them earlier.
A CAB catalog digest can suppress a raw finding while Barnacle reports incomplete scan coverage.
With `DisableCertCheck yes`, startup can import CAB digests. A reload skips the catalogs. [ClamAV Authenticode documentation](https://docs.clamav.net/appendix/Authenticode.html)

Mail URL checks inspect decoded mail bodies up to 100 KiB. `ScanMail` and `PhishingScanURLs` control this stage.
The URL allowlist runs before monitored-host checks.
`HeuristicScanPrecedence` selects the first URL alert. The default profile gives strong signatures precedence over URL alerts.
For distinct deferred monitored-domain and SSL alerts, stock can report either name. Barnacle reports the last alert it encounters.
Local `.gdb` and `.pdb` SHA-256 rules check ordinary HTTP and HTTPS links before displayed-domain checks.
Paired tests cover the three blocked verdict names, local allowances, duplicates, relative links, directory and subdomain hashes, and simple queries.
They also check competing hash candidates, strong-signature precedence, and immediate heuristic precedence.
The pinned engine loads four-byte prefix records but does not use them to report findings.
Conflicting hash rules that lack qualified precedence fail to load with a located error.
Barnacle reports an incomplete scan when URL hash checks need unverified URL handling.
A separate comparison attaches main v63, bytecode v339, and either daily v28187 or daily v28197.
It verifies all archive digests and both stock version replies. [Verified archive digests](benchmarks/database-reload.md)
Both profiles agree on the blocked URL, strong receipt rule, and allowed URL controls.
The test-only matcher reports incomplete for no-finding controls. Stock reports OK.
The production full scan gate remains unchanged.

```sh
BARNACLE_CVD_DIR="$snapshot_dir" BARNACLE_LATER_DAILY_CVD="$later_daily" cargo test --release --locked --bin barnacle stock_url_hashes_across_generations -- --ignored
```

[Phishing signature formats](https://docs.clamav.net/manual/Signatures/PhishSigs.html)

Local `.ftm` files and the pinned `daily.cvd` support fixed-offset modes 0 and 4 for supported file and partition types.
The last eligible matching rule wins within each table.
An active mode 0 rule replaces the built-in file type definitions, including embedded type recognition.
A mode 4 rule can type a partition using its first 1,028 bytes.
Mode 1 uses the body pattern syntax. It checks the required type during initial typing and the raw scan.
Initial matching uses the first 1,024 file bytes. Raw matching also calculates relative offsets against the full object.
A raw type-ignore match ends generic AC matching for that window. Target-specific and whole-file matching follow their own stages.
Unsupported destination types return a database load error.
[File Type Magic format](https://docs.clamav.net/manual/Signatures/FileTypeMagic.html)

### Dynamic module settings

Barnacle loads `daily.cfg` from the verified archive and applies eligible local `.cfg` records in database load order.
All 21 records in the pinned `daily.cvd` expire before functionality level 213, so the engine keeps its defaults.
The ZIP and PDF switches combine with `ScanArchive` and `ScanPDF`. Disabling a parser still permits raw signatures to match the outer file.
The PE import-table switch combines with `ScanPE`. Its rules still validate when the switch is disabled.
Barnacle rejects other effective module changes. A failed reload keeps the preceding generation and its settings.

[Dynamic configuration tests](../tests/dynamic_config_profile.rs) · [Stock module inventory](compatibility/engine-modules.txt) · [ClamAV 1.4.3 configuration loader](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/dconf.c)

## Object handling coverage

The [dynamic module inventory](compatibility/engine-modules.txt) records the engine switches with the official feed.
The daemon's scan options and installed libraries also affect dispatch.
For example, the RAR switch is on. The pinned Debian image lacks the optional UnRAR interface.
ARM JIT, SWIZZOR, and the statistics module show as off in the dynamic settings.

| Handler group | Paired comparisons and remaining work |
| --- | --- |
| Raw, text, script, and HTML | Paired tests exercise HTML, script normalization, MIME, TNEF, uuencoded attachments, CryptFF, and standalone Script Encoder objects. [Text comparisons](../tests/object_text.rs) · [Encoded wrappers](../tests/file_magic_profile/wrappers.rs) |
| Archives and installers | Tests cover compressed streams, archive order, NSIS, AutoIt EA05 and EA06, and ordinary InstallShield packages. The Debian corpus covers split InstallShield cabinets and imploded ZIP members. [Archive and installer coverage](object-handling.md#reference-handlers) |
| Executables | Tests cover PE resources, qualified UPX 3.96, 4.2.4, and 5.3.1 NRV PE32, ELF sections, Mach-O files, and Java classes in JARs. Seven additional packed PE fixtures match the stock unpacked children. [Debian packer comparisons](compatibility/test-corpora.md#debian-corpus-parity) [Executable comparisons](object-handling.md#executable-containers) |
| Documents | Tests cover PDF, XDP, RTF, OLE2, Office XML, HWP, and OneNote. Excel comparisons cover picture entries, nested workbooks, and mixed Office extraction. VBA, XLM, and additional encryption cases remain open. [Document comparisons](object-handling.md#reference-handlers) · [Excel pictures](../tests/object_ole_xls.rs) |
| Media and disks | Tests cover image signature targets, WAVE, SWF, optical images, partition tables, HFS+, DMG, and XAR. Image heuristics and several disk layouts need further comparisons. [Media and disk coverage](object-handling.md#reference-handlers) |

Every remaining object handler needs a benign behavioral fixture under [#9](https://github.com/yavosh/barnacle/issues/9).
Each extracted object must retain its parent context and receive all eligible rules.
For the complete dispatch cases, see the [pinned scanner](https://github.com/Cisco-Talos/clamav/blob/clamav-1.4.3/libclamav/scanners.c).

## Reproduce the inventories

Run these commands inside the isolated Debian reference environment with the pinned packages installed.
Use only the oracle configuration and the verified databases.

```sh
mkdir -p /tmp/barnacle-options
sed -e 's|{root}|/oracle|g' -e 's|{port}|3310|g' docs/compatibility/oracle.conf.in \
  > /tmp/barnacle-options/clamd.conf
clamconf --config-dir=/tmp/barnacle-options | sed -n '/^Config file: clamd.conf$/,/^$/p' \
  | sed '1,2d;/^$/d' > /tmp/barnacle-options/actual.txt
diff -u docs/compatibility/clamd-options.txt /tmp/barnacle-options/actual.txt

printf 'reference probe\n' > /tmp/barnacle-options/sample.txt
clamscan --debug -d "$database_dir" /tmp/barnacle-options/sample.txt > /tmp/barnacle-options/scan.log 2>&1
sed -n -E 's/^LibClamAV debug: (Module .*|   \* Submodule .*)/\1/p' /tmp/barnacle-options/scan.log \
  > /tmp/barnacle-options/modules.txt
diff -u docs/compatibility/engine-modules.txt /tmp/barnacle-options/modules.txt

for name in main daily bytecode; do
  sigtool --info "$database_dir/$name.cvd" || exit 1
  sha256sum "$database_dir/$name.cvd"
  tail -c +513 "$database_dir/$name.cvd" | tar -tzf -
done
```
