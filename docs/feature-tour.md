# Interactive feature discovery tour (`artex-tour`)

Use `cmd/artex-tour` to explore ARTEX's codebase progressively — from simple, pure-Go building blocks to the full multi-agent orchestration layer — with safe, runnable examples and controlled-environment guidance at every stage.

The tour runs **without PostgreSQL, Docker, an LLM provider, or any external target**. Every demo executes real ARTEX Go packages against synthetic in-memory data, disposable temporary directories, or an ephemeral `127.0.0.1` loopback listener that shuts down as soon as the stage returns.

## Quick start: launch the local web UI

From the repository root (Go toolchain matching [go.mod](../go.mod)):

```sh
go run ./cmd/artex-tour serve
```

Open the exact printed `http://127.0.0.1:<port>/` URL in a browser on the same machine. Press **Ctrl+C** to stop.

| Flag | Default | Allowed values |
|---|---|---|
| `--port` | `0` (OS-assigned free port) | `0` or `1024–65535` |
| `--seconds` | `0` (run until Ctrl+C) | `0–86400` |
| Listen address | `127.0.0.1` | Fixed to IPv4 loopback |

In the web UI:
- Step through **14 progressive stages** across 5 tiers using the sidebar or `←` / `→` keys (`R` runs the current demo).
- Progress is stored only in browser `localStorage` (`artex.tour.done.v1` and `artex.tour.theme.v1`).
- Use the **Feature Map** tab to browse and filter every subsystem in the repository, including components that require PostgreSQL, Docker, an LLM provider, or optional sidecars.

To build a reusable local binary instead of using `go run`:

```sh
go build -o artex-tour ./cmd/artex-tour
./artex-tour serve --port 0 --seconds 300
```

## CLI mode

```sh
go run ./cmd/artex-tour list                 # list all 14 progressive stages
go run ./cmd/artex-tour show argv-risk       # overview, files, and safe-use guide
go run ./cmd/artex-tour run cvss             # execute one offline demo
go run ./cmd/artex-tour run all              # execute every demo in order
go run ./cmd/artex-tour map                  # print the complete codebase feature map
go run ./cmd/artex-tour json                 # emit stages and feature map as JSON
```

You can also supply a safe custom input to interactive stages:

```sh
go run ./cmd/artex-tour run cvss "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
go run ./cmd/artex-tour run secrets-redaction "postgres://demo:FakePass@db.example/app?token=FAKE"
go run ./cmd/artex-tour run knowledge "injection"
go run ./cmd/artex-tour run target-normalization "http://0x7f000001:8080/admin"
go run ./cmd/artex-tour run argv-risk "git -C /repo push origin main"
```

Custom inputs stay strictly in memory: shell commands are only AST-parsed and scored (never executed), targets are checked against a synthetic in-memory resolver (no DNS or TCP), and DSNs/URLs are redacted without logging or transmission. **Never enter real credentials or tokens.**

## Local HTTP API

When `serve` is running, the embedded UI talks to two loopback endpoints:

| Method & path | Purpose |
|---|---|
| `GET /api/tour` | Returns `{ "stages": [...], "feature_map": [...] }` |
| `POST /api/stages/{id}/run` | Accepts optional `{ "input": "..." }` (max 8 KiB, unknown fields rejected) and returns `DemoResult` |

## Progressive stages and safe-use guide

| # | Stage ID | Tier | Packages | Mode | Safe custom input | Key control for approved / controlled environments |
|---:|---|---|---|---|---|---|
| 1 | `cvss` | 1 · Foundations | `cvss` | `offline` | CVSS v3.1 vector | Call `cvss.Parse` at input boundaries; store only canonical vectors |
| 2 | `secrets-redaction` | 1 · Foundations | `config`, `sourceintel`, `notify` | `offline` | Synthetic DSN/URL | Redact logs/notifications before truncation; seal DB secrets via `keys/secret.key` (note: arbitrary cookie syntax is not stripped by `sourceintel.RedactSecrets`) |
| 3 | `knowledge` | 1 · Foundations | `knowledge` | `offline` | Search term | Use embedded taxonomy offline; entries grant no permission to test targets |
| 4 | `target-normalization` | 2 · Guardrails | `intercept`, `sandbox` | `offline` | URL/host/IP/CIDR | Keep `ARTEX_SANDBOX=required`, explicit task allow-lists, and management/metadata blocks intact |
| 5 | `argv-risk` | 2 · Guardrails | `intercept`, `guard` | `offline` | Bash command string | Use exact argv-prefix allow rules, disable Turbo for manual review, and set `ARTEX_LANDLOCK=required` |
| 6 | `noise-governor` | 2 · Guardrails | `egress` | `loopback` | — | Set `ARTEX_NOISE_PROFILE=quiet` or `balanced` on approved targets; raw scanners outside the proxy are unpaced |
| 7 | `openapi-surface` | 3 · Static & Contract | `openapi` | `offline` | — | Parse specs with `openapi.Limits`; remote `$ref` URLs are listed, never fetched |
| 8 | `sourceintel-surface` | 3 · Static & Contract | `sourceintel` | `tempdir` | — | Audit only authorized repos; `os.Root` confinement and symlink rejection bound reads |
| 9 | `codegraph-taint` | 3 · Static & Contract | `codegraph` | `offline` | — | Review code without building or running it; missing static edges never prove safety |
| 10 | `binary-surface` | 3 · Static & Contract | `binaryintel`, `android`, `ghidra` | `offline` | — | Never execute untrusted artifacts; run optional Ghidra on an `internal: true` network with no egress |
| 11 | `traffic-har-diff` | 4 · Evidence & Proof | `traffic` | `tempdir` | — | Practice with [local-lab.md](local-lab.md) or sanitized HARs; `DiffIdentity` makes no network calls or authorization verdicts |
| 12 | `jepa-canonicalizer` | 4 · Evidence & Proof | `jepa` | `offline` | — | Leave `ARTEX_JEPA_MODE=off` unless evaluating on an isolated owned lab dataset |
| 13 | `poc-evidence-report` | 4 · Evidence & Proof | `evidence`, `report` | `offline` | — | Replay bundles only on authorized targets or staging replicas; inspect verification state and PoE level |
| 14 | `agent-catalog-budgets` | 5 · Multi-Agent | `agent` | `offline` | — | Keep `ARTEX_UNTRUSTED_BOUNDARY=1`, configure token/turn budgets, and leave `goal_met` unbound |

## Choosing controlled environments

| Environment | Appropriate use |
|---|---|
| `artex-tour` (this tool) | Learn ARTEX packages, guardrails, and output shapes safely offline, in temp dirs, or on an ephemeral loopback fixture. |
| [Local traffic lab](local-lab.md) | Generate synthetic HAR 1.2 exchanges to practice **Traffic → Import HAR** against a disposable ARTEX store. |
| Owned disposable lab apps | Exercise live capture and authorized workflows on isolated local instances you control and discard afterwards. |
| Authorized staging replicas | Run scoped, rate-limited checks under written authorization with synthetic records and disabled external integrations. |

Documentation and examples grant no permission to test third-party systems or shared public demos. See [SECURITY.md](../SECURITY.md) for scope rules and [llm-data-retention.md](llm-data-retention.md) before sending any traffic to a model provider.

## Security posture of the tour server

- Binds strictly to IPv4 loopback (`127.0.0.1`) with no DNS lookups.
- Validates exact `Host` header equality against the bound address to block DNS rebinding.
- Enforces same-origin checks (`Sec-Fetch-Site` and `Origin`) on `POST /api/stages/{id}/run` and caps request bodies at 8 KiB.
- Rejects unknown JSON fields on `POST /api/stages/{id}/run`.
- Serves static assets with a strict `Content-Security-Policy` (no inline scripts, inline styles, or external origins), `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, and `Referrer-Policy: no-referrer`.
- Renders all dynamic DOM content via `textContent` (no `innerHTML`).

## Troubleshooting

- **`go.mod requires go >= ...`**: Use the Go version specified in [go.mod](../go.mod) (or allow `GOTOOLCHAIN=auto` to select a cached matching toolchain).
- **Port already in use**: Omit `--port` (default `0` selects an OS-assigned free port) or choose another port in `1024–65535`.
- **`invalid Host header` (400)**: Open the exact `http://127.0.0.1:<port>/` URL printed at startup rather than `localhost` or another hostname.
- **`cross-origin request refused` (403)**: Submit `POST /api/stages/{id}/run` from the tour UI itself (or a local HTTP client without a foreign `Origin` header).

## Verify changes

```sh
gofmt -l cmd/artex-tour/
go vet ./cmd/artex-tour
go test -v ./cmd/artex-tour
node --check cmd/artex-tour/static/app.js
```

The test suite runs all 14 demos, validates that every referenced repository source file and doc path exists, checks that custom inputs cannot execute commands or echo synthetic secrets, and exercises the HTTP handler security guards.

## Related documentation

- [local-lab.md](local-lab.md) — disposable HTTP fixture for practicing **Traffic → Import HAR**
- [ARCHITECTURE.md](ARCHITECTURE.md) — code-level map, dual-graph architecture, and trust boundaries
- [SANDBOX.md](SANDBOX.md) and [LANDLOCK.md](LANDLOCK.md) — worker isolation and egress enforcement
- [OPS.md](OPS.md) — startup flags, configuration precedence, backups, and secret rotation
- [SECURITY.md](../SECURITY.md) — authorized testing scope and security boundaries
