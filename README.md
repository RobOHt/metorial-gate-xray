# Metorial Gate X-Ray

**Live Workbench:** https://roboht.github.io/metorial-gate-xray/

An interactive HEAD-vs-Patched security, protocol, and distributed-systems verification workbench built for Metorial's open-source backend infrastructure (`metorial/outpost`, `metorial/cosmos`, `metorial/signal`, `metorial/cargo-bay`, `metorial/object-storage`, `metorial/cargo-hold`, `metorial/metorial-go`, `metorial/cli`, and `metorial/metorial`), backed by 9 `git apply --check`-verified unified patches, a 60-case TypeScript/Python SHA-256 parity test suite, and a read-only stdio MCP server.

![Metorial Gate X-Ray — Outpost MCP Proxy Lab](docs/uat/01-outpost-head.png)

## What It Does

Every scenario in this workbench traces directly to verified HEAD commits across Metorial's TypeScript, Go, HashiCorp Vault, and Rust repositories (with zero overlap with existing public `metorial/metorial` issues #160–#222):

1. **Outpost MCP Proxy (`metorial/outpost@a664c95`)**
   - `classifyRequest` fail-open bypass on JSON-RPC batch arrays, `Content-Encoding: gzip`, and `?connection_token` without `Authorization` (bypassing PII redaction and tool-blocking middleware).
   - `parseSseStream` per-chunk CRLF normalization splitting `\r` | `\n` across TCP chunks into spurious `\n\n` frame boundaries.
   - `runStreamableHttpPostExchange` matching server-initiated requests (`sampling/createMessage` with `id: 1`) as terminal replies, bypassing middleware on intermediate SSE frames, and stripping non-2xx OAuth status codes.
   - Default-enabled `OutpostParentAdapter` unauthenticated `/manifest/:outpostId` and `/public-key/:outpostId/:credentialId` routes with URL-decoded `..%2F` traversal signed by the parent Outpost's Ed25519 key.
   - Missing `grantedServices` enforcement in `verifyOutpostRequest`, unconditional `X-Forwarded-Host` trust, vacuous `isManifestAccessAllowed([], parentAccess)`, and default wildcard credentialed CORS (`Access-Control-Allow-Credentials: true`).
2. **Cosmos Fleet Controller & Vault PKI (`metorial/cosmos@251381f`)**
   - `tls.Config.ClientAuth` unset (`tls.NoClientCert`), disabling mTLS even with `COSMOS_TLS_ENABLED=true`, paired with `StreamAgentMessages` falling back to self-asserted `msg.Hostname` and hijacking deployment streams.
   - Static `LoadTLSConfig()` ignoring 24h `VaultCertManager.RenewCertificate()` disk updates (guaranteed fleet-wide TLS outage at 72h cert expiry) plus unchecked Vault `secret.Data` type assertions.
   - Controller gRPC stream concurrency hazards: unlocked `len(s.streams)` map read, concurrent `grpc.ServerStream.Send()`, and dead Stream A `removeStream(hostname)` evicting newly reconnected Stream B.
3. **Signal Webhook Engine (`metorial/signal@b90112b`)**
   - Soft-deleted (`status: 'inactive'`) destinations continuing to receive all future events indefinitely.
   - `updateEventDestination` creating orphan `EventDestinationInstance` records without updating `currentInstanceOid`, plus delivery hardcoding `axios.post()`.
   - Custom `event.headers` overwriting `Metorial-Signature`, `getAxiosSsrfFilter` reusing one protocol Agent (`ERR_INVALID_PROTOCOL` on `http -> https` redirects), Azure `168.63.129.16` SSRF gap, hardcoded `'no_destination'` error overwrites, cleanup `WHERE id = eventId` matching 0 intents, non-idempotent counter increments nulling `payloadJson` mid-retry, and missing terminal `attemptCount`.
4. **Rust & Go Infrastructure (`cargo-bay`, `object-storage`, `cargo-hold`, `metorial-go`, `cli`, `metorial/packages/proto`)**
   - `cargo-bay@2c6591e`: unvalidated `:digest` in `PathBuf::join()` + unchecked non-404 upstream status -> arbitrary file overwrite, permanent cache poisoning, UTF-8 slice panic (`€`), and cross-repository global cache ACL bypass.
   - `object-storage@60d5ff3`: Azure container-wide SAS (`sr=c` instead of `sr=b`), `LocalBackend::with_extension("meta.json")` colliding `doc.pdf` and `doc.txt`, and non-atomic distributed lock split-brain.
   - `cargo-hold@cda36b7`: `get_or_create_tenant` ID/name mismatch causing 404s and orphan tenant rows + concurrent `delete_file` driving tenant quotas negative.
   - `metorial-go@661f1b4`: `sandbox.Port.Do` leaking `Metorial-Sandbox-Token` across cross-origin 3xx redirects + uninitialized `Management.Instance` nil dereference.
   - `cli@945cb4e`: unvalidated `browser.Open` scheme/flags across `login`, `consumer setup`, `signup`, and `claim`.
   - `metorial@019eeb8`: `SlatesProviderProtoHandlerManager._handleInput(null)` double `TypeError` crash, schema-violating `null` default auth input, and `GET`/`HEAD` webhook `Request` body crash.

![Cosmos Vault PKI & mTLS Lab](docs/uat/02-cosmos-vault-timeline.png)

## Verified Unified Patches

All 9 unified diffs live under [`patches/`](patches/) and were checked with `git apply --check` against their exact upstream HEAD commits:

| Patch | Target Repo & Commit | Verification |
| --- | --- | --- |
| `patches/01-outpost-mcp-security-sse-and-parent-adapter.patch` | `metorial/outpost@a664c95` | `git apply --check` PASS |
| `patches/02-cosmos-mtls-vault-reload-and-stream-safety.patch` | `metorial/cosmos@251381f` | `git apply --check` PASS |
| `patches/03-signal-webhook-lifecycle-headers-ssrf-and-idempotency.patch` | `metorial/signal@b90112b` | `git apply --check` PASS |
| `patches/04-cargo-bay-digest-validation-and-scoped-cache.patch` | `metorial/cargo-bay@2c6591e` | `git apply --check` PASS |
| `patches/05-object-storage-azure-blob-sas-local-meta-and-cas-locks.patch` | `metorial/object-storage@60d5ff3` | `git apply --check` PASS |
| `patches/06-cargo-hold-tenant-id-and-atomic-delete.patch` | `metorial/cargo-hold@cda36b7` | `git apply --check` PASS |
| `patches/07-metorial-go-sandbox-redirect-and-management-instance.patch` | `metorial/metorial-go@661f1b4` | `git apply --check` PASS |
| `patches/08-cli-browser-open-validation.patch` | `metorial/cli@945cb4e` | `git apply --check` PASS |
| `patches/09-metorial-proto-null-guard-and-webhook-get.patch` | `metorial/metorial@019eeb8` | `git apply --check` PASS |

## How It Was Tested

```bash
# 1. TypeScript strict typecheck + 60-case Vitest parity suite
npm run typecheck
npm test

# 2. Independent Python 3 60-case SHA-256 parity suite (exact digest match: c7ac3f0b...853a743d)
python -m pytest python/test_parity.py -v
python python/gate_xray_parity.py

# 3. Read-only stdio MCP server end-to-end JSON-RPC 2.0 pipe tests (7 tools)
npm run test:mcp

# 4. Production bundle build
npm run build
```

End-to-end browser UAT screenshots taken against the live GitHub Pages deployment are archived in [`docs/uat/`](docs/uat/).
