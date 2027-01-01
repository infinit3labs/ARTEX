package main

// SafeUse describes how a feature should be operated responsibly in approved,
// lab, or controlled environments.
type SafeUse struct {
	LabMode       string   `json:"lab_mode"`
	Authorization string   `json:"authorization"`
	Controls      []string `json:"controls"`
	Boundaries    []string `json:"boundaries"`
}

// InputSpec describes an optional safe local input a user can pass to a stage demo.
type InputSpec struct {
	Label       string `json:"label"`
	Placeholder string `json:"placeholder"`
	Default     string `json:"default"`
	Help        string `json:"help"`
}

// Stage is one progressive stop on the ARTEX discovery tour.
type Stage struct {
	Order         int        `json:"order"`
	ID            string     `json:"id"`
	Tier          int        `json:"tier"`
	TierTitle     string     `json:"tier_title"`
	Title         string     `json:"title"`
	Subtitle      string     `json:"subtitle"`
	Packages      []string   `json:"packages"`
	Summary       string     `json:"summary"`
	WhatItShows   []string   `json:"what_it_shows"`
	ExampleCmd    string     `json:"example_cmd"`
	SourceFiles   []string   `json:"source_files"`
	Docs          []string   `json:"docs"`
	Mode          string     `json:"mode"` // "offline", "tempdir", "loopback"
	Input         *InputSpec `json:"input,omitempty"`
	SafeUse       SafeUse    `json:"safe_use"`
	NextStageHint string     `json:"next_stage_hint,omitempty"`
}

// CheckResult is one structured finding or assertion from executing a stage demo.
type CheckResult struct {
	Label  string `json:"label"`
	Status string `json:"status"` // "ok", "blocked", "info", "warn"
	Detail string `json:"detail"`
}

// DemoResult is the structured output returned by running one stage demo.
type DemoResult struct {
	StageID    string        `json:"stage_id"`
	Title      string        `json:"title"`
	Mode       string        `json:"mode"`
	DurationMS int64         `json:"duration_ms"`
	Summary    string        `json:"summary"`
	Checks     []CheckResult `json:"checks"`
	Output     any           `json:"output"`
	SafetyNote string        `json:"safety_note"`
}

// FeatureArea catalogs every major package, binary, and subsystem in ARTEX so
// even components that require PostgreSQL, Docker, an LLM, or external devices
// are accounted for in the discovery map.
type FeatureArea struct {
	Category    string   `json:"category"`
	Name        string   `json:"name"`
	Paths       []string `json:"paths"`
	Description string   `json:"description"`
	Needs       string   `json:"needs"`
	SafetyNote  string   `json:"safety_note"`
	TourStageID string   `json:"tour_stage_id,omitempty"`
}

var tourStages = []Stage{
	{
		Order:     1,
		ID:        "cvss",
		Tier:      1,
		TierTitle: "Foundations · Pure Building Blocks",
		Title:     "CVSS v3.1 Validation & Scoring",
		Subtitle:  "Strict parsing, canonical ordering, and derived severity ratings.",
		Packages:  []string{"cvss"},
		Summary:   "Start with the smallest pure package in ARTEX. cvss parses only the 8 CVSS v3.1 base metrics, canonicalizes metric order, and rejects temporal, environmental, duplicate, or malformed vectors instead of silently ignoring them.",
		WhatItShows: []string{
			"Reordered valid base vectors normalize to FIRST Table 15 canonical order.",
			"Score and lowercase severity rating are derived deterministically (never stored separately).",
			"Malformed or out-of-scope metrics fail closed with actionable errors.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run cvss",
		SourceFiles:   []string{"cvss/cvss.go"},
		Docs:          []string{"docs/ARCHITECTURE.md"},
		Mode:          "offline",
		NextStageHint: "Once inputs are validated, ARTEX protects credentials before they leave memory.",
		Input: &InputSpec{
			Label:       "Custom CVSS v3.1 vector",
			Placeholder: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
			Default:     "CVSS:3.1/A:N/I:L/C:H/S:U/UI:R/PR:L/AC:L/AV:N",
			Help:        "Parsed locally in memory; temporal/environmental metrics (E:, RL:, RC:) are intentionally rejected.",
		},
		SafeUse: SafeUse{
			LabMode:       "100% offline pure computation — safe in any workstation, CI pipeline, or air-gapped lab.",
			Authorization: "No target system is contacted; use during triage or review of authorized findings.",
			Controls:      []string{"Call cvss.Parse at every input boundary", "Store only cvss.Canonical output"},
			Boundaries:    []string{"Does not verify exploitability or proof of exploitation (see PoC & report stage)."},
		},
	},
	{
		Order:     2,
		ID:        "secrets-redaction",
		Tier:      1,
		TierTitle: "Foundations · Pure Building Blocks",
		Title:     "Credential, DSN & Notification Redaction",
		Subtitle:  "Scrubbing secrets before logs, static snippets, or outbound alerts.",
		Packages:  []string{"config", "sourceintel", "notify"},
		Summary:   "Before ARTEX logs a database URL, shows a source snippet, or dispatches a Slack/Teams/SMTP/webhook alert, it strips credentials so captured target text cannot leak tokens through third-party channels.",
		WhatItShows: []string{
			"config.Redact masks URL userinfo passwords, secret query parameters, fragments, and libpq password= keywords.",
			"sourceintel.RedactSecrets scrubs API keys, bearer tokens, and passwords in extracted text.",
			"notify.Sanitize copies and scrubs outbound notification items before truncation or rendering.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run secrets-redaction",
		SourceFiles:   []string{"config/config.go", "sourceintel/types.go", "notify/redact.go", "notify/mask.go"},
		Docs:          []string{"docs/OPS.md", "docs/llm-data-retention.md"},
		Mode:          "offline",
		NextStageHint: "With secrets masked, agents still need standard terminology without calling the internet.",
		Input: &InputSpec{
			Label:       "Synthetic DSN or URL to redact (never paste real secrets)",
			Placeholder: "postgres://demo:FakePass123@db.example:5432/artex?sslmode=require&token=FAKE_TOKEN",
			Default:     "postgres://demo:FakePass123@db.example:5432/artex?sslmode=require&token=FAKE_TOKEN",
			Help:        "Processed strictly in memory with config.Redact and sourceintel.RedactSecrets; nothing is logged or sent.",
		},
		SafeUse: SafeUse{
			LabMode:       "100% offline with synthetic fake credentials only.",
			Authorization: "Safe in local dev and CI. Never test with real production keys or customer tokens.",
			Controls:      []string{"config.Redact on startup DSN logs", "notify.Sanitize before channel length truncation", "AES-256-GCM at rest via keys/secret.key"},
			Boundaries:    []string{"Redaction reduces accidental leaks; still review exports and keep ARTEX_NOTIFY_PRIVATE_ENDPOINTS minimal."},
		},
	},
	{
		Order:     3,
		ID:        "knowledge",
		Tier:      1,
		TierTitle: "Foundations · Pure Building Blocks",
		Title:     "Embedded Security Taxonomy Pack",
		Subtitle:  "Offline ATT&CK, WSTG, and CWE lookups with provenance.",
		Packages:  []string{"knowledge"},
		Summary:   "ARTEX ships a small attributed taxonomy pack embedded directly in the binary via go:embed. Planners, workers, and reporters resolve CWE identifiers and testing categories without external network calls.",
		WhatItShows: []string{
			"Embedded source inventory with license, source URL, retrieval date, and entry counts.",
			"knowledge.CanonicalCWE normalizes class names and CWE spellings.",
			"Offline search across attack, wstg, and cwe entries.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run knowledge",
		SourceFiles:   []string{"knowledge/knowledge.go"},
		Docs:          []string{"docs/ARCHITECTURE.md"},
		Mode:          "offline",
		NextStageHint: "Now step up to Tier 2: how ARTEX enforces scope and stops unintended network or shell actions.",
		Input: &InputSpec{
			Label:       "Taxonomy search term",
			Placeholder: "injection",
			Default:     "injection",
			Help:        "Searches embedded cwe, wstg, and attack entries offline.",
		},
		SafeUse: SafeUse{
			LabMode:       "100% offline embedded JSON data (no external lookup, no target contact).",
			Authorization: "Safe everywhere; useful for building structured test checklists for approved engagements.",
			Controls:      []string{"knowledge.Load fails fast if embedded pack is malformed", "Bounded descriptions with source URLs"},
			Boundaries:    []string{"Reference taxonomy only — grants no permission to run tests corresponding to an entry."},
		},
	},
	{
		Order:     4,
		ID:        "target-normalization",
		Tier:      2,
		TierTitle: "Guardrails · Scope & Execution Safety",
		Title:     "Target Canonicalization & Egress Policy",
		Subtitle:  "Stopping obfuscated IPs, loopback escapes, cloud metadata, and management ranges.",
		Packages:  []string{"intercept", "sandbox"},
		Summary:   "Attackers and buggy prompts disguise destinations with uppercase, trailing dots, userinfo, percent-encoding, octal/hex/decimal IPv4, IPv4-mapped IPv6, NAT64, or 6to4. ARTEX normalizes declared targets and hard-denies sensitive ranges even when a task allow-list is broad.",
		WhatItShows: []string{
			"intercept.NormalizeTarget collapses alternative host and IP spellings into canonical Target{Kind, Host, Port}.",
			"sandbox.CommonNeverPrefixes lists hard-denied loopback, unspecified, link-local, metadata, management CGNAT, NAT64, and 6to4 prefixes.",
			"sandbox.NewEgressPolicy + sandbox.WithResolver proves allow/deny verdicts using synthetic DNS answers with zero real lookups.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run target-normalization",
		SourceFiles:   []string{"intercept/target.go", "sandbox/never.go", "sandbox/policy.go"},
		Docs:          []string{"SECURITY.md", "docs/SANDBOX.md", "docs/network-access.md"},
		Mode:          "offline",
		NextStageHint: "After network destinations, ARTEX parses shell commands before they ever execute.",
		Input: &InputSpec{
			Label:       "Target URL, host, IP, or CIDR to evaluate against lab.example.test",
			Placeholder: "http://0x7f000001:8080/admin",
			Default:     "https://API.Lab.Example.Test./v1/items",
			Help:        "Normalized and checked against a synthetic allow-list (lab.example.test, 203.0.113.0/24) using an in-memory resolver — no DNS or TCP.",
		},
		SafeUse: SafeUse{
			LabMode:       "100% offline using sandbox.WithResolver (no DNS queries, no sockets opened).",
			Authorization: "In real engagements, put only explicitly approved domains/CIDRs in task scope and add explicit deny rules.",
			Controls:      []string{"ARTEX_SANDBOX=required", "Per-task allow-list + deny rules", "PinnedDialer + RedirectCheck re-check DNS at dial time"},
			Boundaries:    []string{"Target gate governs tool declarations; sandbox egress governs worker sockets. Loopback, metadata, and 100.64.0.0/10 stay denied even under 0.0.0.0/0."},
		},
	},
	{
		Order:     5,
		ID:        "argv-risk",
		Tier:      2,
		TierTitle: "Guardrails · Scope & Execution Safety",
		Title:     "Command Grammar & Deterministic Risk Scoring",
		Subtitle:  "Strict Bash AST prefix matching and non-LLM risk triage.",
		Packages:  []string{"intercept", "guard"},
		Summary:   "Allow rules must not be bypassed by pipelines, redirections, command substitutions, or wrappers like env/exec/command. ARTEX parses Bash syntax with mvdan.cc/sh/v3 to extract exact argv prefixes and computes deterministic 0–100 risk scores for pending approvals.",
		WhatItShows: []string{
			"Simple commands yield exact argv prefixes (e.g. git push --force -> [git push]).",
			"Flags before subcommands (git -C /repo push), pipelines, redirects, substitutions, and wrappers fail simple-command matching.",
			"intercept.ScoreRisk assigns explainable low/medium/high scores with matched signal reasons.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run argv-risk",
		SourceFiles:   []string{"intercept/argv.go", "intercept/risk.go", "guard/guard.go"},
		Docs:          []string{"docs/ARCHITECTURE.md", "docs/LANDLOCK.md", "docs/managed-execution-scope-and-audit.md"},
		Mode:          "offline",
		NextStageHint: "Now make the first controlled HTTP calls — strictly against our own loopback listener.",
		Input: &InputSpec{
			Label:       "Shell command string to parse and score (NEVER executed)",
			Placeholder: "git push --force origin main",
			Default:     "env curl -d @notes.txt https://api.lab.example.test/upload | head -n 5",
			Help:        "Only AST-parsed and regex-scored locally; never passed to a shell.",
		},
		SafeUse: SafeUse{
			LabMode:       "Pure AST parsing and regex scoring — zero command execution.",
			Authorization: "In approved tests, disable Turbo mode when reviewing sensitive actions so human approval gates apply.",
			Controls:      []string{"Prefer exact argv-prefix allow rules (1–8 tokens)", "Keep [built-in] destructive rules enabled", "Set ARTEX_LANDLOCK=required on artex-runner for fail-closed syscall confinement"},
			Boundaries:    []string{"Built-in command rules are a defense-in-depth tripwire, not an exhaustive syscall boundary; hard containment requires ARTEX_SANDBOX=required."},
		},
	},
	{
		Order:     6,
		ID:        "noise-governor",
		Tier:      2,
		TierTitle: "Guardrails · Scope & Execution Safety",
		Title:     "Target Noise Governor & Loopback Pacing",
		Subtitle:  "Per-host token buckets, jitter, GET coalescing/caching, and 429 backoff.",
		Packages:  []string{"egress"},
		Summary:   "Aggressive automation can accidentally overwhelm an approved staging server. egress wraps HTTP transports with per-host rate limits, concurrency caps, jitter, idempotent GET deduplication/caching, and Retry-After backoff — while leaving off as strict passthrough.",
		WhatItShows: []string{
			"Profiles (quiet, balanced, aggressive) configure RPS, burst, in-flight caps, jitter, cache TTL, and retry budgets.",
			"Multiple concurrent identical GETs under one TaskID coalesce into a single wire hit on our loopback server.",
			"A simulated 429 with Retry-After pauses the host and retries only idempotent bodiless requests.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run noise-governor",
		SourceFiles:   []string{"egress/egress.go", "egress/backoff.go", "egress/pace.go"},
		Docs:          []string{"docs/ctf-mode.md", "docs/scanner-user-agent.md", "docs/ARCHITECTURE.md"},
		Mode:          "loopback",
		NextStageHint: "Tier 3 shifts to rich static & contract analysis with zero target traffic.",
		SafeUse: SafeUse{
			LabMode:       "Runs only against an ephemeral in-process 127.0.0.1:0 handler that closes immediately after the demo.",
			Authorization: "For approved staging or production targets, start with ARTEX_NOISE_PROFILE=quiet or balanced and confirm rate limits in the rules of engagement.",
			Controls:      []string{"ARTEX_NOISE_PROFILE=quiet|balanced|aggressive", "ARTEX_TARGET_USER_AGENT for defender correlation", "ARTEX_TARGET_BACKOFF stays on by default"},
			Boundaries:    []string{"Best effort, not a hard network boundary: raw scanners outside the proxy (e.g., nmap) and commands bypassing the proxy are not paced. Reserve CTF mode for isolated owned targets."},
		},
	},
	{
		Order:     7,
		ID:        "openapi-surface",
		Tier:      3,
		TierTitle: "Static & Contract Analysis · Zero Target Traffic",
		Title:     "Offline OpenAPI / Swagger Surface Parsing",
		Subtitle:  "Flattening untrusted API descriptions with strict bounds and no external fetches.",
		Packages:  []string{"openapi"},
		Summary:   "Given an OpenAPI 3.x or Swagger 2.0 spec in JSON or YAML, openapi.Parse extracts servers, security schemes, public vs authenticated operations, parameters, bodies, and response field names — treating the spec itself as hostile input.",
		WhatItShows: []string{
			"Distinguishes public operations from credential-protected operations and resolves local JSON pointers (#/...).",
			"Records external $ref URLs in ExternalRefs without ever opening files or making network requests.",
			"Flags credential-like fields that contain embedded example/default values without echoing secrets.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run openapi-surface",
		SourceFiles:   []string{"openapi/openapi.go", "openapi/schema.go", "openapi/tree.go"},
		Docs:          []string{"docs/openapi-surface.md"},
		Mode:          "offline",
		NextStageHint: "When source code is available for grey-box review, sourceintel maps routes and sinks.",
		SafeUse: SafeUse{
			LabMode:       "100% offline parsing of an embedded synthetic OpenAPI 3.0 document.",
			Authorization: "Use on API specs exported from your own services or provided under an authorized engagement.",
			Controls:      []string{"openapi.Limits caps bytes, nodes, depth, operations, and fields", "Never fetches remote $ref URLs", "Sanitizes snippets via sourceintel.BoundSnippet"},
			Boundaries:    []string{"Documents can be stale or incomplete; compare against real staging traffic or source code before assuming a route is protected."},
		},
	},
	{
		Order:     8,
		ID:        "sourceintel-surface",
		Tier:      3,
		TierTitle: "Static & Contract Analysis · Zero Target Traffic",
		Title:     "Static Source Surface Extraction",
		Subtitle:  "Bounded grey-box discovery of routes, auth hints, and redacted sinks.",
		Packages:  []string{"sourceintel"},
		Summary:   "In authorized white-box or grey-box reviews, sourceintel walks a bounded directory tree without executing code, discovering HTTP routes, auth hints, and candidate dangerous sinks while rejecting symlinks and redacting secrets from snippets.",
		WhatItShows: []string{
			"Extracts routes (method, path, handler, auth hint) across supported languages.",
			"Flags sink categories (e.g. sqli, rce, hardcoded_secret) with bounded, secret-redacted snippets.",
			"Rejects symlinks escaping the root and reports exact scan counters in ExtractStats.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run sourceintel-surface",
		SourceFiles:   []string{"sourceintel/types.go", "sourceintel/extract.go", "sourceintel/mask.go"},
		Docs:          []string{"docs/code-graph.md"},
		Mode:          "tempdir",
		NextStageHint: "Listing sinks is only step one — codegraph traces whether input actually reaches them.",
		SafeUse: SafeUse{
			LabMode:       "Writes a tiny synthetic sample repo to os.MkdirTemp, scans it offline, and deletes it on exit.",
			Authorization: "Run only against source repositories you own or are explicitly authorized to audit.",
			Controls:      []string{"ExtractRoot uses os.Root confinement", "MaxFiles, MaxFileBytes, MaxRoutes, MaxSinks, and Deadline bound work", "Symlinks are rejected and counted"},
			Boundaries:    []string{"Static pattern extraction produces leads, not confirmed vulnerabilities — verify reachability and exploitability safely in a controlled lab."},
		},
	},
	{
		Order:     9,
		ID:        "codegraph-taint",
		Tier:      3,
		TierTitle: "Static & Contract Analysis · Zero Target Traffic",
		Title:     "Call Graphs & Bounded Taint Slicing",
		Subtitle:  "Tracing source-to-sink data flow and sanitizer coverage without running code.",
		Packages:  []string{"codegraph"},
		Summary:   "codegraph parses Go via go/parser and ten other languages by tokens into an in-memory symbol and call graph. Queries distinguish exact edges from name-only guesses and perform bounded taint slicing separating open paths from sanitizer-blocked paths.",
		WhatItShows: []string{
			"codegraph.Build indexes functions, receivers, imports, and call certainty (exact, name, ambiguous).",
			"Index.FindSymbols and Index.Graph explore callers/callees breadth-first.",
			"Index.Slice finds unsanitized paths to a sink and reports sanitizer-protected paths separately in Blocked.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run codegraph-taint",
		SourceFiles:   []string{"codegraph/codegraph.go", "codegraph/load.go", "codegraph/query.go", "codegraph/taint.go", "codegraph/diff.go"},
		Docs:          []string{"docs/code-graph.md"},
		Mode:          "offline",
		NextStageHint: "When source isn't available, binaryintel inspects compiled artifacts without executing them.",
		SafeUse: SafeUse{
			LabMode:       "100% in-memory synthetic Go snippet — nothing is built, executed, or downloaded.",
			Authorization: "Safe for offline code review of authorized repositories and patch diffs.",
			Controls:      []string{"Strict Limits for files, tree bytes, symbols, calls, and taint work budget", "Supports PatchSurface for diff-focused reviews"},
			Boundaries:    []string{"Reflection, macros, generated code, and framework dispatch are invisible to static call graphs — a missing edge never proves absence of risk."},
		},
	},
	{
		Order:     10,
		ID:        "binary-surface",
		Tier:      3,
		TierTitle: "Static & Contract Analysis · Zero Target Traffic",
		Title:     "Compiled Binary Metadata Inspection",
		Subtitle:  "Hostile-safe ELF/PE/Mach-O headers, hardening checks, and redacted strings.",
		Packages:  []string{"binaryintel", "android", "ghidra"},
		Summary:   "binaryintel inspects ELF, PE, and Mach-O files strictly by reading bounded headers and tables — never executing, unpacking, or disassembling them. The companion android package parses APKs statically, and an optional Ghidra sidecar handles deep decompilation on an isolated internal network.",
		WhatItShows: []string{
			"Constructs a tiny valid synthetic ELF64 binary in memory and computes SHA-256 identity.",
			"Evaluates ELF hardening checks (pie, nx, relro, stack_canary, fortify, etc.) with explicit unknown vs absent semantics.",
			"Extracts embedded endpoint hints and secret previews (first/last chars + SHA-256, never raw values).",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run binary-surface",
		SourceFiles:   []string{"binaryintel/surface.go", "binaryintel/elf.go", "android/surface.go", "ghidra/client.go"},
		Docs:          []string{"docs/binary-surface.md", "docs/android.md", "docs/ghidra.md"},
		Mode:          "offline",
		NextStageHint: "Tier 4 connects static discovery to captured traffic, structural ML, and proof-carrying reports.",
		SafeUse: SafeUse{
			LabMode:       "100% in-memory synthetic ELF64 header bytes; zero execution, zero files written.",
			Authorization: "Analyze only binaries/APKs provided in an authorized engagement or your own build artifacts.",
			Controls:      []string{"Bounded symbol/section tables defeat decompression/allocation bombs", "Never executes or unpacks binaries", "Ghidra overlay uses internal: true, read_only, cap_drop: ALL"},
			Boundaries:    []string{"Signatures are not verified and strings inside a binary can be forged; unknown checks are not weaknesses. Output is untrusted data."},
		},
	},
	{
		Order:     11,
		ID:        "traffic-har-diff",
		Tier:      4,
		TierTitle: "Evidence · Traffic, World Model & Proof",
		Title:     "HAR Import, Route Hints & Identity Diff",
		Subtitle:  "Idempotent capture storage, offline access comparisons, and deception provenance.",
		Packages:  []string{"traffic"},
		Summary:   "Every finding in ARTEX aims to keep its receipts. Here we open a disposable local traffic store, import a synthetic HAR 1.2 capture twice to verify deduplication, compare two identities offline with DiffIdentity, and classify passive route hints by rendering provenance.",
		WhatItShows: []string{
			"First ImportHAR records all synthetic exchanges; re-importing skips every duplicate.",
			"DiffIdentity compares status, normalized headers, credentials state, and changed JSON fields without sending a single packet.",
			"ExtractDeceptionRouteHints separates visible active_or_rendered routes from unrendered_only HTML comment/hidden hints.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run traffic-har-diff",
		SourceFiles:   []string{"traffic/har.go", "traffic/identity_diff.go", "traffic/deception.go", "traffic/traffic.go"},
		Docs:          []string{"docs/local-lab.md", "docs/traffic-har.md", "docs/identity-diff.md", "docs/browser-sessions.md"},
		Mode:          "tempdir",
		NextStageHint: "Before an optional world model scores captured traffic, jepa strips every raw value.",
		SafeUse: SafeUse{
			LabMode:       "Uses a disposable os.MkdirTemp traffic store with synthetic Alice/Bob HAR entries and cleans up automatically.",
			Authorization: "Prefer deploy/local-lab/lab.py or sanitized HARs from your own sessions. Never import live third-party cookies/tokens without explicit authorization.",
			Controls:      []string{"traffic_retention_days prunes raw captures while keeping bound evidence", "Review HAR headers/cookies/bodies for secrets before sharing", "Capture only the intended tab in the browser extension"},
			Boundaries:    []string{"DiffIdentity reports captured differences, not an authorization verdict — different credentials do not prove different users or ownership."},
		},
	},
	{
		Order:     12,
		ID:        "jepa-canonicalizer",
		Tier:      4,
		TierTitle: "Evidence · Traffic, World Model & Proof",
		Title:     "Value-Free Structural Canonicalization (JEPA)",
		Subtitle:  "Turning HTTP exchanges into numbers, hashes, and sketches without leaking values.",
		Packages:  []string{"jepa"},
		Summary:   "ARTEX's optional world-model sidecar (ARTEX_JEPA_MODE=off by default) never sees URLs, parameter names, passwords, cookies, or body text. jepa converts requests and responses into structural Actions, Credentials flags, and Shapes so responses differing only by nonce/timestamp match.",
		WhatItShows: []string{
			"ActionOf extracts method, content type, param location, payload family, and count — withholding passwords from echo removal.",
			"CredentialsOf reports header presence, scheme, and entropy bucket without retaining secret bytes.",
			"ShapeOf and Distance prove two JSON responses differing only in dynamic nonce/timestamp share an identical structural skeleton.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run jepa-canonicalizer",
		SourceFiles:   []string{"jepa/canon.go", "jepa/shape.go", "jepa/client.go"},
		Docs:          []string{"docs/jepa.md"},
		Mode:          "offline",
		NextStageHint: "Next, turn verified evidence into deterministic proof bundles and injection-safe reports.",
		SafeUse: SafeUse{
			LabMode:       "100% offline pure struct transforms — no sidecar container or model checkpoint needed.",
			Authorization: "Leave ARTEX_JEPA_MODE=off unless evaluating on an isolated lab dataset you own.",
			Controls:      []string{"Short deadline + circuit breaker so a dead sidecar never blocks a task", "Value-free structural schema only"},
			Boundaries:    []string{"The world model cannot widen scope, forbid a request, or record a fact. Verify privacy requirements before training on any captured engagement traffic."},
		},
	},
	{
		Order:     13,
		ID:        "poc-evidence-report",
		Tier:      4,
		TierTitle: "Evidence · Traffic, World Model & Proof",
		Title:     "PoC Evaluation & Injection-Safe Reporting",
		Subtitle:  "Deterministic replay verdicts and neutralizing untrusted Markdown headings.",
		Packages:  []string{"evidence", "report"},
		Summary:   "Findings are untrusted-data pipelines too: a target response can influence a finding's title or summary. evidence evaluates observed replay responses deterministically, and report renders Markdown/CSV deliverables that neutralize injected headings and preserve proof strength.",
		WhatItShows: []string{
			"evidence.EvaluatePoCStep + EvaluatePoCVerdict produce reproduced vs not_reproduced verdicts from concrete assertions.",
			"report.Markdown and report.FindingsMarkdown sanitize embedded newlines and heading markers in finding titles.",
			"Quality states distinguish verified, unverified, No record, and Lookup failed — never collapsing DB errors into absence.",
		},
		ExampleCmd:    "go run ./cmd/artex-tour run poc-evidence-report",
		SourceFiles:   []string{"evidence/poc_bundle.go", "evidence/store.go", "report/report.go", "report/findings.go"},
		Docs:          []string{"docs/proof-bundles.md", "docs/vulnerability-traffic-evidence.md", "docs/clean-room-retest.md"},
		Mode:          "offline",
		NextStageHint: "Finally, Tier 5 ties everything together in the multi-agent tool catalog and budget ledger.",
		SafeUse: SafeUse{
			LabMode:       "100% offline evaluation against synthetic ObservedHTTPResponse structs and synthetic findings.",
			Authorization: "Run generated repro scripts or clean-room retests only against authorized targets or disposable staging replicas.",
			Controls:      []string{"PoC bundles parameterize secrets as {{NAME}} placeholders", "CSV/Markdown sanitization prevents heading/formula spoofing", "Back up keys/secret.key separately from PostgreSQL dumps"},
			Boundaries:    []string{"A weak assertion or missing baseline weakens proof strength; always inspect VerificationStatus and PoE level before submitting a report."},
		},
	},
	{
		Order:     14,
		ID:        "agent-catalog-budgets",
		Tier:      5,
		TierTitle: "Orchestration · Multi-Agent Platform",
		Title:     "Tool Catalog, Untrusted Boundary & Budgets",
		Subtitle:  "How ARTEX constrains LLM roles, frames tool output, and caps runaway spend.",
		Packages:  []string{"agent"},
		Summary:   "In full deployments, the planner, worker, goals, mainagent, auto, pentest, and retester roles share a dual-graph loop (asset graph + exploration graph). This final stage inspects the live built-in tool catalog from code, checks the prompt-injection framing default, and drives a real BudgetLedger into forced wrap-up.",
		WhatItShows: []string{
			"agent.BuiltinToolSeeds enumerates every managed domain tool and its default role bindings — confirming goal_met stays unbound by default.",
			"agent.UntrustedBoundaryEnabled reports whether nonce-tagged tool-output framing is active (on unless disabled).",
			"agent.NewBudgetLedger tracks planner/worker spend, enters AtMargin wrap-up reserve, blocks new dispatch, and enforces HardExhausted.",
		},
		ExampleCmd:  "go run ./cmd/artex-tour run agent-catalog-budgets",
		SourceFiles: []string{"agent/toolcatalog.go", "agent/untrusted_boundary.go", "agent/budget.go", "agent/planner.go", "agent/worker.go"},
		Docs:        []string{"docs/ARCHITECTURE.md", "docs/OPS.md", "docs/local-models.md", "docs/context-telemetry.md"},
		Mode:        "offline",
		SafeUse: SafeUse{
			LabMode:       "100% offline catalog inspection and in-memory BudgetLedger simulation — no LLM key, Postgres, or Docker required.",
			Authorization: "For live autonomous runs, start with an explicit task scope, Turn/Token/Cost budgets, noise profile, and human approvals enabled (turbo: false).",
			Controls:      []string{"Keep ARTEX_UNTRUSTED_BOUNDARY=1", "Set ARTEX_TASK_BUDGET_TOKENS / ARTEX_INTENT_BUDGET_TOKENS", "Leave goal_met unbound so prove_goal closes tasks", "Set ARTEX_LLM_PRIVATE_ENDPOINTS explicitly for local Ollama"},
			Boundaries:    []string{"Prompt-injection framing reduces model confusion but is not a permission boundary — keep tool approvals, scope gates, and ARTEX_SANDBOX=required enforced."},
		},
	},
}

var codebaseFeatureMap = []FeatureArea{
	{
		Category:    "Core Engine & API",
		Name:        "HTTP API, Auth, SSE & Task Engine",
		Paths:       []string{"cmd/artex", "server"},
		Description: "Monolithic Go net/http server (~270 routes), JWT auth, first-run setup token, SSE live stream, Manager lifecycle, and event-driven Engine loop (planner + N workers).",
		Needs:       "PostgreSQL + optional LLM provider",
		SafetyNote:  "Binds 127.0.0.1:8787 by default; set ARTEX_TRUSTED_PROXIES behind nginx and keep keys/ 0700.",
	},
	{
		Category:    "Core Engine & API",
		Name:        "Dual-Graph Persistence & Migrations",
		Paths:       []string{"db"},
		Description: "Shared asset graph (companies, company_scope, assets, task_scope) and per-task exploration graph (explorations, exploration_nodes, activity, coverage ledger) with AES-256-GCM sealed secret columns.",
		Needs:       "PostgreSQL 16+",
		SafetyNote:  "Back up keys/secret.key separately from pg_dump; ciphertext is bound to table.column AAD.",
	},
	{
		Category:    "Core Engine & API",
		Name:        "Multi-Agent Roles & Dual-Graph Tools",
		Paths:       []string{"agent", "skills"},
		Description: "goals, planner, worker, mainagent, auto, pentest, and retester built on Norma SDK, plus 20+ built-in SKILL.md playbooks, anti-poll/failure-loop guards, and shared worker trace search.",
		Needs:       "LLM provider (or keyless local Ollama)",
		SafetyNote:  "Keep untrusted-output framing on, set task/intent budgets, and leave goal_met unbound.",
		TourStageID: "agent-catalog-budgets",
	},
	{
		Category:    "Guardrails & Isolation",
		Name:        "Approval Gate, Argv Rules & Target Gate",
		Paths:       []string{"intercept", "guard"},
		Description: "PreToolUse hook enforcement, exact Bash AST argv-prefix matching, risk scoring, target normalization, PinnedDialer/RedirectCheck, and audit history with approver attribution.",
		Needs:       "Offline logic (UI/history need DB)",
		SafetyNote:  "Disable Turbo mode for manual review; deny rules always outrank Turbo.",
		TourStageID: "argv-risk",
	},
	{
		Category:    "Guardrails & Isolation",
		Name:        "Container Sandbox, Egress Proxy & Landlock",
		Paths:       []string{"sandbox", "egress-guard", "landlock", "cmd/artex-runner", "cmd/artex-egress-proxy", "cmd/artex-exec-wrap"},
		Description: "Per-task isolated worker containers via artex-runner, internal Docker/Kubernetes networks, HTTP/SOCKS5 allow-list egress proxy, hard-denied metadata/management CIDRs, and Linux Landlock confinement.",
		Needs:       "Docker or Kubernetes + runner token",
		SafetyNote:  "Default ARTEX_SANDBOX=required; add ARTEX_LANDLOCK=required for fail-closed kernel confinement.",
		TourStageID: "target-normalization",
	},
	{
		Category:    "Guardrails & Isolation",
		Name:        "Noise Governor & Backoff",
		Paths:       []string{"egress"},
		Description: "Per-host token bucket, jitter, concurrency caps, GET coalescing/caching, 429/503 Retry-After backoff, and optional scanner User-Agent attribution.",
		Needs:       "Offline / loopback testable",
		SafetyNote:  "Best-effort pacing for proxied/platform traffic; raw scanners outside proxy are unpaced.",
		TourStageID: "noise-governor",
	},
	{
		Category:    "Static & Binary Intelligence",
		Name:        "OpenAPI & Source Surface Extraction",
		Paths:       []string{"openapi", "sourceintel"},
		Description: "Bounded offline parsing of OpenAPI 3.x / Swagger 2.0 specs and multi-language web source trees (routes, auth hints, redacted sinks) without external fetches or execution.",
		Needs:       "Offline",
		SafetyNote:  "Rejects symlinks and external $ref URLs; audit only authorized codebases.",
		TourStageID: "sourceintel-surface",
	},
	{
		Category:    "Static & Binary Intelligence",
		Name:        "Code Graph, Taint Slicing & Patch Diff",
		Paths:       []string{"codegraph"},
		Description: "Go + 10-language static symbol and call graph index with certainty labels, BFS callers/callees, bounded taint slicing, and git/patch diff surface analysis.",
		Needs:       "Offline",
		SafetyNote:  "Missing static edges do not prove absence of dynamic/framework paths.",
		TourStageID: "codegraph-taint",
	},
	{
		Category:    "Static & Binary Intelligence",
		Name:        "Binary, Android & Ghidra Analysis",
		Paths:       []string{"binaryintel", "android", "ghidra", "cmd/artex-android-surface"},
		Description: "Bounded ELF/PE/Mach-O header/hardening/import/string inspection, static APK parsing, optional ADB helpers (artex-adb*), and isolated Ghidra headless REST sidecar.",
		Needs:       "Offline for static; sidecar for Ghidra",
		SafetyNote:  "Never executes target binaries; Ghidra sidecar runs on internal: true with no egress.",
		TourStageID: "binary-surface",
	},
	{
		Category:    "Traffic, Evidence & Deliverables",
		Name:        "Recording MITM Proxy, HAR, Rewrite & Wire Tools",
		Paths:       []string{"traffic", "wire", "oob", "enrich", "cmd/artex-nmap"},
		Description: "go-mitmproxy recorder (:8788), CA pinning, HAR 1.2 import/export, rewrite & tamper hooks, IdentityDiff, passive deception hints, DNS enrichment, OOB listener, and raw HTTP/race helpers.",
		Needs:       "Offline for HAR/diff; controlled lab for active capture",
		SafetyNote:  "Use deploy/local-lab/lab.py for safe HAR practice; DNS enrichment uses its own ARTEX_DNS_RESOLVERS boundary.",
		TourStageID: "traffic-har-diff",
	},
	{
		Category:    "Traffic, Evidence & Deliverables",
		Name:        "Evidence Store, PoC Bundles, CVSS & Reports",
		Paths:       []string{"evidence", "cvss", "knowledge", "report", "cmd/artex-evidence-verify"},
		Description: "Encrypted evidence snapshots, artex.poc_bundle.v1 replay verification, CVSS v3.1 scoring, embedded ATT&CK/WSTG/CWE pack, and injection-safe Markdown/CSV reporting.",
		Needs:       "Offline for evaluation/rendering",
		SafetyNote:  "Verify proof bundles only on authorized targets or clean-room staging replicas.",
		TourStageID: "poc-evidence-report",
	},
	{
		Category:    "LLM, Integrations & Operations",
		Name:        "LLM Pool, Policy, Recording & Telemetry",
		Paths:       []string{"llmpool", "llmpolicy", "llmrec", "telemetry", "sidequestion"},
		Description: "Multi-provider rotation/failover (Anthropic, OpenAI, Responses, Bedrock gateway, Ollama), circuit breakers, full wire capture, OpenTelemetry GenAI traces, and operator side-questions.",
		Needs:       "Configured LLM profile",
		SafetyNote:  "Review docs/llm-data-retention.md before sending sensitive traffic; private endpoints require ARTEX_LLM_PRIVATE_ENDPOINTS.",
	},
	{
		Category:    "LLM, Integrations & Operations",
		Name:        "World Model Sidecar (JEPA)",
		Paths:       []string{"jepa", "jepa_service"},
		Description: "Optional predictive scoring sidecar operating strictly on value-free structural Actions, Credentials flags, and Shapes extracted from recorded traffic.",
		Needs:       "Optional artex-jepa sidecar",
		SafetyNote:  "Off by default (ARTEX_JEPA_MODE=off); cannot widen scope or authorize requests.",
		TourStageID: "jepa-canonicalizer",
	},
	{
		Category:    "LLM, Integrations & Operations",
		Name:        "MCP, Chat Bridge, Notifications & Cold Archives",
		Paths:       []string{"mcphttp", "chatbridge", "notify", "archivestore", "cmd/artex-mcp-server", "cmd/artex-mcp-bridge", "cmd/artex-archive-check"},
		Description: "Remote HTTP/SSE MCP client + bundled MCP server, Telegram chat bridge, Slack/Teams/Feishu/DingTalk/WeCom/email/webhook notifications with SSRF checks, and S3-compatible cold task archives.",
		Needs:       "External service credentials",
		SafetyNote:  "Management ranges denied by default; notify.Sanitize scrubs secrets before delivery.",
		TourStageID: "secrets-redaction",
	},
	{
		Category:    "Frontend & Labs",
		Name:        "Embedded Web UI, Browser Extension & Safe Labs",
		Paths:       []string{"web", "extension", "deploy/local-lab", "deploy/helm", "docs"},
		Description: "Next.js 16 + React 19 dashboard (statically exported & embedded via -tags embedui), Chrome/Edge traffic capture extension, Helm chart, and standalone local HTTP traffic lab.",
		Needs:       "Node.js >= 20.9 to build web/; Python 3.9+ for local-lab",
		SafetyNote:  "Use NEXT_PUBLIC_MOCK=1 for backend-free UI preview; capture only the intended browser tab.",
	},
}

func findStage(id string) (Stage, bool) {
	for _, s := range tourStages {
		if s.ID == id {
			return s, true
		}
	}
	return Stage{}, false
}
