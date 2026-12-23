# Metorial Gate X-Ray

**Live page:** https://roboht.github.io/metorial-gate-xray/outpost/

![Outpost before and after the fix, with a batched call](docs/uat/06-outpost-real-adapter-batch.png)

## A blocked tool still runs when the call arrives in a batch

[Outpost](https://github.com/metorial/outpost) is Metorial's open source MCP proxy. Its docs say middleware runs for every MCP message crossing the proxy, and [example 04](https://github.com/metorial/outpost/blob/a664c95/apps/mcp-proxy/examples/04-block-dangerous-tool.ts) uses that to block a tool called `delete_database`.

At commit `a664c95` the block holds for a single call. Wrap the same call in a JSON-RPC batch array and it goes through, because `classifyRequest` only recognises a single JSON-RPC object and everything else falls through to `passthrough`, which forwards the bytes without running any middleware. A gzipped body takes the same path.

| How the call is sent | Middleware saw it | `delete_database` ran | With the fix |
| --- | --- | --- | --- |
| On its own | yes | no | same as before |
| Inside a batch | no | **yes** | refused with 400 |
| Gzipped | no | **yes**, if something upstream unzips it | refused with 415 |

The [live page](https://roboht.github.io/metorial-gate-xray/outpost/) runs Outpost's own adapter and that middleware in the browser, before and after the fix, in front of a small MCP server built with the official SDK.

## The fix

[`outpost-live/refuse-batch-and-gzip.patch`](outpost-live/refuse-batch-and-gzip.patch) refuses both shapes on the connect routes and leaves everything else alone, including requests with no `Authorization` header, which Outpost forwards on purpose so that upstream can answer 401. MCP dropped batching in its [June 2025 revision](https://modelcontextprotocol.io/specification/2025-06-18/changelog).

All 553 existing Outpost tests pass with the patch, along with 5 new ones, and 4 of those fail without it. The changed files also pass Outpost's Prettier config and a strict type check.

```bash
# with metorial/outpost checked out at a664c95 and its dependencies installed
git -C ../outpost apply "$PWD/outpost-live/refuse-batch-and-gzip.patch"
OUTPOST_ROOT=../outpost node ../outpost/node_modules/vitest/vitest.mjs run --config outpost-live/vitest.config.mjs

# rebuild the page from two checkouts, one unmodified and one patched
node outpost-live/build.mjs ../outpost ../outpost-patched dist/outpost
```

### Limits

- The MCP server behind the page is a stand in. I have not tested Metorial's hosted endpoint, so this shows what Outpost forwards and not what the platform does with it.
- A client that still batches under the March 2025 revision would now get a 400. Running each message in the batch through the middleware is the other way to fix this.

## The simulation workbench

https://roboht.github.io/metorial-gate-xray/ is an earlier page that models Metorial's code in TypeScript. It does not run that code, and I have not checked it against running services, so read it as notes.

Corrected on 2026-12-23 after running Outpost's real source and tests:

- The first Outpost patch applied cleanly but failed 8 of Outpost's 553 tests. The one above replaces it, also at its old path.
- Forwarding a request with no `Authorization` header is intended behaviour, and the page no longer counts it as a flaw.
- Outpost does send `Vary: Origin` and matches its CORS allowlist exactly. The page said otherwise.
- Outpost does not match granted services by prefix. `verifyOutpostRequest` returns the list to its caller without comparing it.

Those are the errors I have found so far, and there may be others.

What the workbench models:

1. **Outpost MCP Proxy (`metorial/outpost@a664c95`)**
   - Batch arrays and compressed bodies skipping middleware, covered above with the real code.
   - `parseSseStream` normalising line endings per chunk, so a `\r` and `\n` split across two chunks become a frame boundary.
   - `runStreamableHttpPostExchange` matching a server request that reuses the client's id as the final reply.
   - `OutpostParentAdapter` decoding `..%2F` in its `/manifest` and `/public-key` route parameters.
   - `isManifestAccessAllowed` returning true for an empty list, and CORS reflecting any origin with credentials when no allowlist is set.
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

## Patches

All 9 diffs under [`patches/`](patches/) apply cleanly to the commit they name. Only the Outpost one has been run against its repo's own tests, so treat the others as proposals.

| Patch | Target Repo & Commit | Verification |
| --- | --- | --- |
| `patches/01-outpost-mcp-security-sse-and-parent-adapter.patch` | `metorial/outpost@a664c95` | 553 existing and 5 new tests pass |
| `patches/02-cosmos-mtls-vault-reload-and-stream-safety.patch` | `metorial/cosmos@251381f` | `git apply --check` PASS |
| `patches/03-signal-webhook-lifecycle-headers-ssrf-and-idempotency.patch` | `metorial/signal@b90112b` | `git apply --check` PASS |
| `patches/04-cargo-bay-digest-validation-and-scoped-cache.patch` | `metorial/cargo-bay@2c6591e` | `git apply --check` PASS |
| `patches/05-object-storage-azure-blob-sas-local-meta-and-cas-locks.patch` | `metorial/object-storage@60d5ff3` | `git apply --check` PASS |
| `patches/06-cargo-hold-tenant-id-and-atomic-delete.patch` | `metorial/cargo-hold@cda36b7` | `git apply --check` PASS |
| `patches/07-metorial-go-sandbox-redirect-and-management-instance.patch` | `metorial/metorial-go@661f1b4` | `git apply --check` PASS |
| `patches/08-cli-browser-open-validation.patch` | `metorial/cli@945cb4e` | `git apply --check` PASS |
| `patches/09-metorial-proto-null-guard-and-webhook-get.patch` | `metorial/metorial@019eeb8` | `git apply --check` PASS |

## How the workbench was tested

These check the simulation against itself and against its Python copy, not against Metorial's code.

```bash
# 1. TypeScript strict typecheck + 60-case Vitest parity suite
npm run typecheck
npm test

# 2. Independent Python 3 60-case SHA-256 parity suite (exact digest match: f93ad5a8...3f1bf06c)
python -m pytest python/test_parity.py -v
python python/gate_xray_parity.py

# 3. Read-only stdio MCP server end-to-end JSON-RPC 2.0 pipe tests (7 tools)
npm run test:mcp

# 4. Production bundle build
npm run build
```

End-to-end browser UAT screenshots taken against the live GitHub Pages deployment are archived in [`docs/uat/`](docs/uat/).
