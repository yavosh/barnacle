# Local Depot upload service preflight

The December 5, 2026 local integration preflight used Depot's unmodified upload service and Clamd client.
It tested private SQLite stores and disk blobs against stock clamd and the current Barnacle release.
All seven subtests passed their specified expectations.
The results do not establish drop-in parity: stock accepts an ordinary clean miss, while Barnacle fails closed.

## Results

Use a harmless synthetic stationery receipt and one matching local whole-file hash rule.
Both daemons load only that same rule.
The test contains no actual malware or EICAR fixture.

Each one-shot case uses a fresh SQLite store and disk backend.
The test queries the actual stored row and reads the private blob.
It checks nonservability through Depot's `File.Servable` predicate.

| Case | Expected and observed result |
| --- | --- |
| Stock local finding | Stored infected verdict and exact `Barnacle.Depot.Receipt.UNOFFICIAL` signature. Nonservable, with the original receipt bytes retained. |
| Barnacle local finding | Same exact infected verdict, signature, nonservable result, and retained receipt bytes. |
| Stock configured stream-size error | A 1,025-byte ordinary payload exceeds the 1 KiB limit. The service returns `ErrScanFailed` and leaves zero file rows and blob files. |
| Barnacle configured stream-size error | Same size-limit failure, sentinel, and zero remaining rows or blobs. |
| Stock ordinary miss | Stored clean verdict, empty signature, original requested expiry, and exact bytes. Servable. |
| Barnacle ordinary miss | The actual incomplete-scan reply maps to `ErrScanFailed`. Zero file rows or blob files remain. |
| Barnacle resumable miss, then stock retry | The incomplete reply retains a pending, nonservable row and committed bytes. An empty retry at the same complete offset uses stock and completes cleanly. |

Both local findings replace the requested 24-hour retention with the configured two-hour quarantine TTL.
The test checks the expiry and exact signature on the persisted row.
For one-shot scan failures, a direct SQLite count verifies zero file rows.
A directory walk verifies zero remaining blob files.

The resumable case checks the pending state, received offset, no verdict, and no download token after Barnacle's incomplete reply.
It verifies the stored chunk and assembled body both contain the original receipt.
The test then supplies the real stock Clamd client and sends no additional bytes.
The retry preserves the same file ID, original requested expiry, and exact payload.
The completed row is clean and servable.
It does not use a no-op scanner or a skipped verdict.

This is a service-layer preflight, not a staging upload or a download endpoint test.
The [local HTTPS owner API follow-up](depot-https-preflight.md) checks the same outcomes over genuine mutual TLS.
Staging, production upload flows, and rollback rehearsal remain unqualified.
Keep stock authoritative for production verdicts.

## Inputs and platform

The Depot revision was `531704866a5d1881f23a4beb633dcdefb0da6bb9`.
The Barnacle worktree base was `d121d13f73d25700e2b7de31af67563b867f6e38`.
Its Rust source and lockfile matched the [current release comparison](current-memory-comparison.md).
The test used that exact uninstrumented release binary.

Build the test with Go 1.27.3 for Linux arm64 and disable CGO.
Use the cached module dependencies only.
The runtime was the pinned Debian 13 arm64 image `sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac`.
The guest kernel was `7.2.12-orbstack-00394-gbecdd6130068`.
The test container used CPU 0, a 2 GiB hard limit, and zero swap.
It ran as UID and GID 1000, with external networking disabled.

The test checks the exact stock package version `1.4.3+dfsg-1`.
Both private foreground daemons answer `PING` and report `ClamAV 1.4.3` over their Unix sockets.
The fixture disables caching and timed self-checks and sets `StreamMaxLength 1K`.
It does not load the signed production feed.
No credentials, configuration files from Depot, or user data enter the test.

| Artifact | SHA-256 |
| --- | --- |
| Barnacle release | `4320e427fe6cdf0cc0d9ea6e463c25cb73d3ab3fcb2308fd363373da92a4994e` |
| Linux arm64 test executable | `a3e85d9d17b0c278d348d24b48a0f77ae621bfa4557baba6e100579821cf7ba1` |
| Depot go.mod | `6dc75cd54912744cd06e77a2047c69a337b3cfe59b349df16a16f12050ddb4fa` |
| Depot go.sum | `8d956dade4ad4920ef5eb3a136a61a0d419c024488d62139b116aa47cb325d01` |
| Added test fixture | `aa444d6346f6557a9726980dbf296eed44dd5137b736f323f4e0b670a872828d` |

## Reproduce locally

Use the [test fixture](depot-upload-preflight_test.go) and the [explicit tracked-file manifest](depot-upload-preflight-files.txt).
The manifest contains only 54 required files: production Go source, module metadata, and embedded SQLite migrations.
Do not copy the whole Depot checkout, its local configuration, or its untracked files.

Set `barnacle_checkout`, `depot_checkout`, `module_cache`, and `go_bin` to the local paths.
Use an already populated offline Go module cache and the Go 1.27.3 executable.
Set `barnacle_bin` to the pinned Linux arm64 release build.
Build Barnacle offline using the [current release method](current-memory-comparison.md#platform-and-reproduction).

```sh
set -eu
depot_rev=531704866a5d1881f23a4beb633dcdefb0da6bb9
scratch=$(mktemp -d)
mkdir -p "$scratch/depot" "$scratch/bin" "$scratch/home" "$scratch/gopath" "$scratch/gocache"
fixtures="$barnacle_checkout/docs/benchmarks"
while IFS= read -r file; do
  mkdir -p "$scratch/depot/$(dirname "$file")"
  git -C "$depot_checkout" show "$depot_rev:$file" > "$scratch/depot/$file"
done < "$fixtures/depot-upload-preflight-files.txt"
cp "$fixtures/depot-upload-preflight_test.go" "$scratch/depot/internal/upload/barnacle_preflight_test.go"
(
  cd "$scratch/depot"
  env -i PATH="$(dirname "$go_bin"):/usr/bin:/bin" HOME="$scratch/home" \
    GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
    GOPATH="$scratch/gopath" GOMODCACHE="$module_cache" GOCACHE="$scratch/gocache" \
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
    "$go_bin" test -mod=readonly -c -o "$scratch/bin/upload-preflight.test" ./internal/upload
)

docker run --rm --network none --user 1000:1000 --cpuset-cpus=0 \
  --memory=2g --memory-swap=2g --entrypoint sh \
  --mount "type=bind,source=$scratch/bin/upload-preflight.test,target=/bench/upload-preflight.test,readonly" \
  --mount "type=bind,source=$barnacle_bin,target=/bench/barnacle,readonly" \
  sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac -ec '
    test "$(cat /sys/fs/cgroup/memory.max)" = 2147483648
    test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
    test "$(cat /sys/fs/cgroup/cpuset.cpus.effective)" = 0
    exec /bench/upload-preflight.test -test.run "^TestBarnacleDepotUploadPreflight$" -test.v -test.timeout 120s
  '
```

The runtime creates and removes only its own temporary database, blobs, rules, and Unix sockets.
A missing module dependency fails the offline build rather than downloading it.

The full-feed [release preflight](current-memory-comparison.md#current-release-preflight) still fails full equivalence.
Do not infer production readiness or performance from this local service test.
Keep [issue #5](https://github.com/yavosh/barnacle/issues/5) and [issue #12](https://github.com/yavosh/barnacle/issues/12) open.
