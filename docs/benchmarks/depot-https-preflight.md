# Local Depot HTTPS owner upload preflight

The December 5, 2026 preflight exercised Depot's unmodified owner HTTP API over real mutual TLS.
It used private SQLite and disk stores with actual stock and Barnacle Clamd clients.
All seven subtests passed their specified expectations.
Stock accepts the ordinary clean receipt; Barnacle's incomplete result fails closed.

## Authentication and scope

Generate an ephemeral CA, server certificate, and owner client certificate in memory.
The server certificate identifies the loopback IP.
The client certificate carries the test owner's common name.
The private server requires and verifies client certificates against the ephemeral CA.
The client trusts that CA and verifies the server certificate.
No private key is written to disk or printed.

Record the public client certificate in private SQLite and refresh Depot's real client registry.
Start the actual `httpd.Server` with `httpd.NewAPI` and the registry.
Its unmodified API mount establishes the owner from the TLS certificate.
The test does not inject an owner context or bypass certificate verification.

The server binds an ephemeral `127.0.0.1` port.
The client refuses nonloopback dial targets and does not follow redirects.
Use a fresh private HTTP server and store for each subtest.
The scanner daemons use only private Unix sockets and the same synthetic local receipt hash rule.
No signed production feed, actual malware, EICAR fixture, or deployed certificate enters this test.

## Results

Each one-shot upload uses the normal authenticated `PUT /api/v1/files` route.
The configured HTTP file limit is 16 KiB.
The scanner stream limit is 1 KiB.

| Case | Expected and observed HTTP result | Persistence |
| --- | --- | --- |
| Stock local finding | `422`, `infected`, exact `Barnacle.Depot.Receipt.UNOFFICIAL` signature | Infected row and retained receipt |
| Barnacle local finding | Same `422`, error, verdict, and signature | Same quarantine evidence |
| Stock stream-size error | `503`, `scan_unavailable` | Zero file rows and blob files |
| Barnacle stream-size error | Same `503` and error | Zero file rows and blob files |
| Stock ordinary miss | `201`, clean, servable | Exact receipt bytes and clean row |
| Barnacle ordinary miss | `503`, `scan_unavailable` | Zero file rows and blob files |
| Barnacle resumable miss, then stock retry | `POST 201`, failed `PATCH 503`, stock retry `PATCH 204` | Same file ID and receipt bytes, clean and servable after stock |

Both quarantine responses use the message `file rejected: malware detected`.
They include the file ID and signature, but no download token or URL.
The authenticated owner `GET` returns `200` and marks each quarantined file nonservable.
The stored signature matches the HTTP response.
Both quarantine rows replace the requested 24-hour expiry with the configured two-hour quarantine TTL.

Both size-error cases submit an ordinary 1,025-byte payload.
It exceeds the scanner limit but not the API's file-size limit.
The HTTP failure has error `scan_unavailable` and message `upload could not be scanned`.
The same response handles Barnacle's ordinary incomplete scan.
A direct SQLite count and private directory walk verify no file row or blob remains.

The stock clean response and owner `GET` report a clean, servable verdict and no signature.
The stored row and receipt bytes match the response.
Barnacle does not produce a clean result for the same ordinary miss.

### Resumable retry

Create a normal Tus upload over HTTPS using `POST`.
Check the returned relative file location, zero offset, and declared length.
Submit the receipt through `PATCH` at offset zero.

Barnacle's incomplete result returns `503 scan_unavailable`.
The response retains the complete received offset.
Authenticated `HEAD` returns `204` with that same offset and length.
Authenticated `GET` returns the pending, nonservable row.
The private store retains the original chunk and assembled body bytes with no completed verdict or download token.

Stop only the private HTTPS server.
Start another private server with the same SQLite store, blobs, registry, and genuine test certificate.
Its new unmodified upload service uses the actual stock Clamd client.
Send an empty authenticated `PATCH` at the same complete offset.
The response is `204` with the same offset.
The owner `GET` reports the same file ID as clean and servable.
The persisted row retains its expiry and exact receipt bytes.
No bytes are resubmitted, and no skipped or no-op scanner verdict is used.

This is a local positive-authentication owner API preflight.
It does not qualify deployment certificate management, revocation behavior, public download endpoints, staging, production upload flows, or rollback.
Keep stock authoritative.

## Inputs and platform

The Depot revision was `531704866a5d1881f23a4beb633dcdefb0da6bb9`.
The Barnacle base was `46d7793`.
Its Rust source and lockfile matched the [current measured release](current-memory-comparison.md).
Use the same uninstrumented release binary.

Build the Go test with Go 1.27.3 for Linux arm64 and disable CGO.
Use only the prepopulated offline module cache.
The runtime is the pinned Debian 13 arm64 image `sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac`.
The guest kernel was `7.2.12-orbstack-00394-gbecdd6130068`.
The container uses CPU 0, a 2 GiB hard limit, zero swap, and UID/GID 1000.
Disable external networking.

The fixture verifies stock package `1.4.3+dfsg-1`.
Both private daemons answer `PING` and report exact local `ClamAV 1.4.3` version replies.
Their configuration disables caching and timed self-checks.
Both use the same local synthetic receipt rule and `StreamMaxLength 1K`.

| Artifact | SHA-256 |
| --- | --- |
| Barnacle release | `4320e427fe6cdf0cc0d9ea6e463c25cb73d3ab3fcb2308fd363373da92a4994e` |
| Linux arm64 HTTPS test | `b313c8ccd13e648d7ed4df4a6233f2142dc111d7119d7958808cd41f000783b7` |
| Depot go.mod | `6dc75cd54912744cd06e77a2047c69a337b3cfe59b349df16a16f12050ddb4fa` |
| Depot go.sum | `8d956dade4ad4920ef5eb3a136a61a0d419c024488d62139b116aa47cb325d01` |
| Added fixture | `ff863e9323112b2ea5a996043834dd1bf655e9257bf34f5d73c86577f724976d` |

## Reproduce locally

Use the [HTTPS fixture](depot-https-preflight_test.go) and [explicit tracked-file manifest](depot-https-preflight-files.txt).
The manifest lists 126 files required to build the unmodified HTTP package.
It includes production Go source, module metadata, embedded static UI assets, and SQLite migrations.
Do not copy the whole Depot tree, local configuration, credentials, or untracked files.

Set `barnacle_checkout`, `depot_checkout`, `module_cache`, and `go_bin` to local paths.
Set `barnacle_bin` to the pinned Linux arm64 release build.
See the [offline release method](current-memory-comparison.md#platform-and-reproduction).

```sh
set -eu
depot_rev=531704866a5d1881f23a4beb633dcdefb0da6bb9
scratch=$(mktemp -d)
mkdir -p "$scratch/depot" "$scratch/bin" "$scratch/home" "$scratch/gopath" "$scratch/gocache"
fixtures="$barnacle_checkout/docs/benchmarks"
while IFS= read -r file; do
  mkdir -p "$scratch/depot/$(dirname "$file")"
  git -C "$depot_checkout" show "$depot_rev:$file" > "$scratch/depot/$file"
done < "$fixtures/depot-https-preflight-files.txt"
cp "$fixtures/depot-https-preflight_test.go" "$scratch/depot/internal/httpd/barnacle_https_preflight_test.go"
(
  cd "$scratch/depot"
  env -i PATH="$(dirname "$go_bin"):/usr/bin:/bin" HOME="$scratch/home" \
    GOENV=off GOWORK=off GOTOOLCHAIN=local GOPROXY=off GOSUMDB=off \
    GOPATH="$scratch/gopath" GOMODCACHE="$module_cache" GOCACHE="$scratch/gocache" \
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 \
    "$go_bin" test -mod=readonly -c -o "$scratch/bin/https-preflight.test" ./internal/httpd
)

docker run --rm --network none --user 1000:1000 --cpuset-cpus=0 \
  --memory=2g --memory-swap=2g --entrypoint sh \
  --mount "type=bind,source=$scratch/bin/https-preflight.test,target=/bench/https-preflight.test,readonly" \
  --mount "type=bind,source=$barnacle_bin,target=/bench/barnacle,readonly" \
  sha256:ec58da8b850d4a14a055dd07901d0e4921ec9758be95493cceee0878b2f5d0ac -ec '
    test "$(cat /sys/fs/cgroup/memory.max)" = 2147483648
    test "$(cat /sys/fs/cgroup/memory.swap.max)" = 0
    test "$(cat /sys/fs/cgroup/cpuset.cpus.effective)" = 0
    exec /bench/https-preflight.test -test.run "^TestBarnacleDepotHTTPSPreflight$" -test.v -test.timeout 120s
  '
```

The test creates only private temporary databases, blobs, rules, and listeners.
It generates certificates in memory and records only public client material.
The offline build fails if a required module is unavailable.

The [service-level preflight](depot-upload-preflight.md) establishes the underlying upload outcomes.
The [full-feed preflight](current-memory-comparison.md#current-release-preflight) still fails equivalence.
This test does not qualify full-feed detection parity, warmed memory, or throughput.
Keep [issue #5](https://github.com/yavosh/barnacle/issues/5) and [issue #12](https://github.com/yavosh/barnacle/issues/12) open.
