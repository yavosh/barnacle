# Reduce resident rule storage

The December 4, 2026 readiness experiment measured two ways to reduce rule storage. Shrinking unused vector capacity did not establish a useful resident saving. Removing unused name fields from shared search rules reduced median anonymous memory by **18.18 MiB** across three independent pairs.

These results measure startup and readiness. They do not qualify full scan performance or detection parity.

## Attribute vector capacity

Start with a disposable source copy of commit `8befd822e0226db337ba7575a5951022fc4f999d`. Record only aggregate vector lengths, capacities, and element sizes after constructing the body and logical indexes. Compute used bytes from length and reserved bytes from capacity. Group nested vectors by element type; do not record individual rules, programs, or search keys.

The [raw capacity measurements](resident-vector-capacity.csv) contain 29 group totals per trial. They cover the long-lived vectors in both indexes and their search tables. Boxed slices, hash table storage, automaton internals, allocator overhead, and temporary scan state are outside this accounting.

| Group | Length | Capacity | Element bytes | Unused capacity (MiB) |
| --- | ---: | ---: | ---: | ---: |
| Logical children | 1,461,065 | 2,097,152 | 72 | 43.68 |
| Logical records | 312,340 | 524,288 | 48 | 9.70 |
| Logical bindings | 1,461,065 | 2,097,152 | 8 | 4.85 |
| Body rules | 101,736 | 131,072 | 72 | 2.01 |
| Logical search seed offsets | 898,739 | 1,126,320 | 8 | 1.74 |
| Logical search groups | 1,034,552 | 1,137,856 | 16 | 1.58 |

All measured vectors contained 177.02 MiB of used element storage and reserved 241.97 MiB. The unused nominal capacity was 64.95 MiB. These numbers do not measure committed physical pages.

### Rejected experiment: shrink spare capacity

In a second disposable build, call `shrink_to_fit` on logical children, records, and bindings after construction. Do this before building the search index. The three calls reduce unused nominal capacity by 58.23 MiB. The aggregate vector lengths remain unchanged.

Run three pairs using the same diagnostic counters in both variants. The table shows medians in MiB and seconds. See the [raw readiness readings](resident-shrink-pairs.csv) for every baseline and ready sample.

| Variant | Startup (s) | Ready current | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: |
| Diagnostic base | 5.055 | 791.3 | 639.0 | 151.8 | 873.5 |
| Shrink | 4.800 | 779.6 | 633.8 | 146.1 | 861.9 |

The median anonymous decrease was only 5.14 MiB. The paired decreases were 5.13, 8.25, and 0.21 MiB. File-backed charges also varied substantially between pairs. One shrink run retained 4.9 MiB of file charges, compared with 153.1 MiB for its base.

The third pair had identical file charges and saved only 0.21 MiB of anonymous memory. Releasing nominal reservation did not reliably release equivalent resident bytes. Shrinking may also reallocate storage. Do not adopt this change based on these measurements.

## Remove unused names from shared rules

The raw body matcher needs a name for each accepted rule. Logical child rules use the same search structure, but their names come from the owning logical record. File-type search rules also do not need a name in that structure.

Keep raw body names in a vector aligned with the accepted body rule IDs. The name lookup and deferred PUA callback still resolve the same ID. The loader adds both the name and the rule only after accepting the record. Search order, logical bindings, eligibility, and reported names remain unchanged.

On the tested arm64 build, `size_of::<Rule>()` decreased from 72 to 56 bytes. The 1,461,065 logical children need 22.29 MiB less used element storage. The separate raw name vector still stores every accepted body name.

### Uninstrumented readiness comparison

Build the unchanged base and the name-layout change from the same revision. Run independent pairs, alternating the first variant. Unlike the shrink experiment, these releases contain no capacity instrumentation.

| Variant | Repetition | Startup (s) | Ready current (MiB) | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Base | 1 | 4.869 | 789.2 | 634.6 | 153.7 | 871.5 |
| Optimized | 1 | 4.958 | 769.1 | 616.7 | 151.5 | 851.4 |
| Optimized | 2 | 4.896 | 763.1 | 616.7 | 146.1 | 845.3 |
| Base | 2 | 5.038 | 781.5 | 634.9 | 146.1 | 863.7 |
| Base | 3 | 4.799 | 781.8 | 634.9 | 146.1 | 864.1 |
| Optimized | 3 | 4.815 | 758.5 | 611.7 | 146.1 | 840.8 |

| Variant | Startup median (s) | Ready current (MiB) | Anonymous | File-backed | Lifetime peak |
| --- | ---: | ---: | ---: | ---: | ---: |
| Base | 4.869 | 781.8 | 634.9 | 146.1 | 864.1 |
| Optimized | 4.896 | 763.1 | 616.7 | 146.1 | 845.3 |

The paired anonymous decreases were 17.95, 18.19, and 23.14 MiB. The difference between medians was 18.18 MiB. Median total readiness memory decreased by 18.75 MiB, and median startup peak decreased by 18.74 MiB. Median file-backed charges were unchanged.

The layout change reduces actual anonymous memory consistently, unlike the capacity-only experiment. The [raw paired readings](resident-layout-pairs.csv) retain baseline and readiness counters for all six runs. The startup timing does not establish a speed improvement or regression.

The optimized median readiness memory still exceeds the 745.1 MiB diagnostic comparator from the [earlier stock pair](ready-memory.md). That separate series does not qualify warm idle memory or complete workload performance.

## Inputs and method

Use the same pinned signed feed and configuration as the [startup peak comparison](startup-peak.md#platform-inputs-and-reproduction). Both the capacity experiment and the layout comparison used Debian 13 arm64, with stock package `1.4.3+dfsg-1`. The Docker guest used Linux `7.2.12-orbstack-00394-gbecdd6130068` and cgroup v2. The scanner had a 1,536 MiB hard limit. Its driver had a 512 MiB hard limit. Both used CPU 0 and zero swap, with no `memory.high` limit. Neither used external networking or privileged mode.

Prepare each trial in a fresh scanner container with freshly copied or cloned archives. Do not flush shared guest or host caches. Both variants use the same release driver and private configuration. The driver stops after `PING` and the exact `ClamAV 1.4.3/28197/Mon Nov 30 06:27:54 2026` reply. Every measured pass report was empty.

Build offline with Rust 1.99.1, Cargo 1.99.1, and the verified locked cache. The diagnostic builds use aggregate counters only. The measured uninstrumented base matches the preceding startup optimization binary.

| Artifact | SHA-256 |
| --- | --- |
| Capacity diagnostic base | `df58b7ac9a3c9668c19d190f0fc09f8fb27848cd4abdf22f12f70cc7f41658c3` |
| Disposable shrink build | `11b13ba2621b4ec6dcec165a0e543ba03f04a4205656bf7a9159f206811a079a` |
| Uninstrumented layout base | `3f318bc432aeffb54004c70872dd5e1d2622632c011be9a138663e7149605c7a` |
| Uninstrumented layout optimized | `e0b76efb151d1c89ea7f392027020ecaca096ef0067ade39341d971a2e4345ce` |
| Release readiness driver | `650eeae519fcc75511d562489463143be1de8baf98aed4bc30fb67fa2c9b0a61` |
| Daemon configuration | `31b17e086c0d9c4e2ec732f1e26164467f8e3dc7092b0a4d841021e46db2eacf` |

Reproduce the layout comparison using the [paired ready-only instructions](startup-peak.md#platform-inputs-and-reproduction). Use the base commit and the name-layout changes in this update. Compare medians only after collecting all three matching pairs.

## Regression evidence

The deferred body finding test now checks the accepted rule IDs after skipping a future record. It verifies the exact names and callback order. The raw name table does not alter the logical child IDs or the production coverage gate.

Native formatting, lint, tests, and build passed with the locked offline dependencies. The scoped native suite passed 380 tests, with 169 ignored and 12 unrelated UPX tests filtered. The pinned Debian body-count, body-order, logical-signature, and PUA suites passed 13 tests, including their stock comparisons. The signed PUA-enabled generation load also passed.

| Signed qualification profile | Cases | Exact findings | Internal misses | Incomplete | Disagreements | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Ordinary, two verified generations | 52 | 4 | 48 | 0 | 0 | 0 | 0 |
| Additional diagnostic | 2 | 0 | 2 | 0 | 0 | 0 | 0 |
| Bytecode only | 84 | 3 | 81 | 0 | 0 | 0 | 0 |

These aggregate [qualification outcomes](../bytecode.md#full-signed-feed-differential-corpus) preserve the production incomplete result. They do not establish complete scan parity. The [full-daemon release preflight](full-daemon-preflight.md) remains open.
The [idle reload follow-up](idle-reload-memory.md) measures replacement activation peaks without scans.
