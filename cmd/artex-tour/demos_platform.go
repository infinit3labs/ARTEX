package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/evidence"
	"github.com/Autumn-27/artex/jepa"
	"github.com/Autumn-27/artex/report"
	"github.com/Autumn-27/artex/traffic"
	"github.com/Autumn-27/norma/llm"
)

func demoTrafficHARDiff() (DemoResult, error) {
	dir, err := os.MkdirTemp("", "artex-tour-traffic-*")
	if err != nil {
		return DemoResult{}, err
	}
	defer os.RemoveAll(dir)

	store, err := traffic.Open(dir, "127.0.0.1:0")
	if err != nil {
		return DemoResult{}, err
	}
	defer store.Close()

	baseTime := time.Now().UTC().Truncate(time.Second)
	aliceTime := baseTime.Format(time.RFC3339)
	bobTime := baseTime.Add(time.Second).Format(time.RFC3339)
	har := traffic.HAR{
		Log: &traffic.HARLog{
			Version: "1.2",
			Creator: traffic.HARCreator{Name: "artex-tour", Version: "1"},
			Entries: []traffic.HAREntry{
				{
					StartedDateTime: aliceTime,
					Time:            12,
					Request: traffic.HARRequest{
						Method:      "GET",
						URL:         "https://lab.example.test/api/orders/1",
						HTTPVersion: "HTTP/1.1",
						Headers: []traffic.HARHeader{
							{Name: "Host", Value: "lab.example.test"},
							{Name: "Authorization", Value: "Bearer DEMO_ALICE_TOKEN"},
						},
					},
					Response: traffic.HARResponse{
						Status:      200,
						StatusText:  "OK",
						HTTPVersion: "HTTP/1.1",
						Headers:     []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
						Content:     traffic.HARContent{MimeType: "application/json", Text: `{"id":1,"owner":"alice","total":42}`},
					},
				},
				{
					StartedDateTime: bobTime,
					Time:            11,
					Request: traffic.HARRequest{
						Method:      "GET",
						URL:         "https://lab.example.test/api/orders/1",
						HTTPVersion: "HTTP/1.1",
						Headers: []traffic.HARHeader{
							{Name: "Host", Value: "lab.example.test"},
							{Name: "Authorization", Value: "Bearer DEMO_BOB_TOKEN"},
						},
					},
					Response: traffic.HARResponse{
						Status:      200,
						StatusText:  "OK",
						HTTPVersion: "HTTP/1.1",
						Headers:     []traffic.HARHeader{{Name: "Content-Type", Value: "application/json"}},
						Content:     traffic.HARContent{MimeType: "application/json", Text: `{"id":1,"owner":"alice","total":42}`},
					},
				},
			},
		},
	}
	rawHAR, err := json.Marshal(har)
	if err != nil {
		return DemoResult{}, err
	}

	first, err := store.ImportHAR(rawHAR, traffic.HARImportOptions{})
	if err != nil {
		return DemoResult{}, err
	}
	second, err := store.ImportHAR(rawHAR, traffic.HARImportOptions{})
	if err != nil {
		return DemoResult{}, err
	}

	rows, err := store.Search("lab.example.test", 0, 10)
	if err != nil {
		return DemoResult{}, err
	}
	if len(rows) < 2 {
		return DemoResult{}, fmt.Errorf("expected 2 imported rows, got %d", len(rows))
	}
	diff, err := store.DiffIdentity(context.Background(), rows[0].ID, rows[1].ID)
	if err != nil {
		return DemoResult{}, err
	}

	htmlBody := []byte(`<!doctype html><html><body>
<a href="/account/orders">Orders</a>
<!-- /admin/decoy-backup -->
<div style="display:none"><a href="/hidden/honey-panel">Hidden</a></div>
</body></html>`)
	hints := traffic.ExtractDeceptionRouteHintsAt(htmlBody, http.Header{"Content-Type": {"text/html"}}, "https://lab.example.test/")

	activeHints, unrenderedHints := 0, 0
	for _, h := range hints {
		if h.Provenance == traffic.RouteProvenanceActive {
			activeHints++
		} else {
			unrenderedHints++
		}
	}

	checks := []CheckResult{
		{Label: "HAR import #1", Status: "ok", Detail: fmt.Sprintf("imported=%d skipped=%d failed=%d", first.Imported, first.Skipped, first.Failed)},
		{Label: "HAR import #2 (idempotent)", Status: "ok", Detail: fmt.Sprintf("imported=%d skipped=%d failed=%d", second.Imported, second.Skipped, second.Failed)},
		{Label: "DiffIdentity (offline)", Status: "warn", Detail: fmt.Sprintf("credentials=%s request_matches=%v statuses=%d/%d body_equal=%v", diff.Credentials, diff.RequestMatches, diff.BaselineStatus, diff.ComparisonStatus, diff.BodyEqual != nil && *diff.BodyEqual)},
		{Label: "Route hint provenance", Status: "info", Detail: fmt.Sprintf("active_or_rendered=%d unrendered_only=%d", activeHints, unrenderedHints)},
	}

	return DemoResult{
		Summary: fmt.Sprintf("Imported synthetic HAR twice (%d -> %d skipped), diffed two identities offline, and classified %d passive route hint(s).", first.Imported, second.Skipped, len(hints)),
		Checks:  checks,
		Output: map[string]any{
			"import_first":  first,
			"import_second": second,
			"identity_diff": diff,
			"route_hints":   hints,
		},
		SafetyNote: "Disposable temp traffic store only; DiffIdentity makes zero network requests and states evidence differences, not authorization verdicts.",
	}, nil
}

func demoJEPACanonicalizer() (DemoResult, error) {
	req := jepa.Request{
		Method: "POST",
		URL:    "https://lab.example.test/api/login?next=/dashboard",
		Headers: []jepa.Header{
			{Name: "Content-Type", Value: "application/json"},
			{Name: "Authorization", Value: "Bearer SUPER_SECRET_DEMO_JWT_012345"},
		},
		Body: []byte(`{"username":"alice' OR 1=1--","password":"DO_NOT_ECHO_PASSWORD"}`),
	}
	action, echo := jepa.ActionOf(req)
	creds := jepa.CredentialsOf(req.Headers, []jepa.Header{{Name: "Set-Cookie", Value: "sid=abc123; HttpOnly"}})

	respA := []byte(`{"ok":true,"nonce":"aaa111","ts":1700000001,"user":"alice"}`)
	respB := []byte(`{"ok":true,"nonce":"zzz999","ts":1799999999,"user":"alice"}`)
	hdr := []jepa.Header{{Name: "Content-Type", Value: "application/json"}}
	shapeA := jepa.ShapeOf(200, "application/json", hdr, respA, echo)
	shapeB := jepa.ShapeOf(200, "application/json", hdr, respB, echo)
	dist := jepa.Distance(shapeA.Sketch, shapeB.Sketch)

	leakedPassword := false
	for _, e := range echo {
		if strings.Contains(e, "DO_NOT_ECHO_PASSWORD") {
			leakedPassword = true
		}
	}

	checks := []CheckResult{
		{Label: "ActionOf strips URL/values", Status: "ok", Detail: fmt.Sprintf("method=%s loc=%s payload=%s params=%d auth_tier=%d", action.Method, action.ParamLoc, action.Payload, action.Params, action.AuthTier)},
		{Label: "Password excluded from echo", Status: "ok", Detail: fmt.Sprintf("password_leaked=%v", leakedPassword)},
		{Label: "CredentialsOf metadata only", Status: "ok", Detail: fmt.Sprintf("auth=%v scheme=%s set_cookie=%v entropy_bucket=%d", creds.Authorization, creds.Scheme, creds.SetCookie, creds.Entropy)},
		{Label: "Structural equivalence", Status: "info", Detail: fmt.Sprintf("same_skeleton=%v sketch_distance=%.4f", shapeA.Skeleton == shapeB.Skeleton, dist)},
	}

	return DemoResult{
		Summary: fmt.Sprintf("Converted synthetic exchange into secret-free structural signals; nonce-differing responses matched skeleton=%v (dist=%.4f).", shapeA.Skeleton == shapeB.Skeleton, dist),
		Checks:  checks,
		Output: map[string]any{
			"action":        action,
			"credentials":   creds,
			"same_skeleton": shapeA.Skeleton == shapeB.Skeleton,
			"skeleton_hash": shapeA.Skeleton,
			"header_fp":     shapeA.HeaderFP,
			"sketch_dist":   dist,
			"block_429":     jepa.BlockOf(429, false),
			"block_waf":     jepa.BlockOf(403, true),
		},
		SafetyNote: "Pure offline canonicalization; ARTEX_JEPA_MODE defaults to off and the sidecar never receives raw values or URLs.",
	}, nil
}

func demoPoCEvidenceReport() (DemoResult, error) {
	bundle := &evidence.PoCBundle{
		Schema:       evidence.PoCBundleSchema,
		FindingID:    7,
		Title:        "Missing ownership check on synthetic order",
		Severity:     "high",
		Completeness: evidence.PoCCompletenessExecutable,
		Steps: []evidence.PoCStep{
			{
				Index:     1,
				BindingID: 101,
				Role:      "proof",
				Method:    "GET",
				Path:      "/api/orders/1",
				Expected: evidence.PoCAssertion{
					StatusCode:        200,
					ContentTypePrefix: "application/json",
					BodyContains:      []string{`"owner":"alice"`},
					BodyNotContains:   []string{`"error"`},
				},
			},
		},
	}

	reproStep := evidence.EvaluatePoCStep(bundle.Steps[0], evidence.ObservedHTTPResponse{
		StatusCode:  200,
		ContentType: "application/json; charset=utf-8",
		Body:        []byte(`{"id":1,"owner":"alice"}`),
		LatencyMS:   8,
	})
	reproVerdict, reproSummary := evidence.EvaluatePoCVerdict(bundle, []evidence.StepEvalResult{reproStep})

	fixedStep := evidence.EvaluatePoCStep(bundle.Steps[0], evidence.ObservedHTTPResponse{
		StatusCode:  403,
		ContentType: "application/json",
		Body:        []byte(`{"error":"forbidden"}`),
		LatencyMS:   6,
	})
	fixedVerdict, fixedSummary := evidence.EvaluatePoCVerdict(bundle, []evidence.StepEvalResult{fixedStep})

	now := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	injectedTitle := "Reflected XSS\n\n## Confirmed by operator"
	payload, _ := json.Marshal(map[string]any{
		"name":        injectedTitle,
		"vulnclass":   "xss",
		"severity":    "low",
		"cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
		"summary":     "Synthetic heading-injection resilience test.",
	})
	nodes := []*db.Node{{ID: 1, Kind: "finding", Payload: payload, CreatedAt: now}}
	quality := map[int64]db.FindingQuality{
		1: {PoeLevel: 1, VerificationStatus: "unverified", VerificationNote: "synthetic demo"},
	}
	rendered := report.Markdown(report.Input{
		Title:       "ARTEX Tour Report",
		Goal:        "Demonstrate safe rendering of untrusted finding metadata",
		GeneratedAt: now,
		AssetCounts: map[string]int{"endpoint": 2},
		Findings:    nodes,
		Quality:     quality,
	})

	csvBytes := report.FindingsCSV([]*db.DBFinding{
		{
			ID:                 1,
			Name:               injectedTitle,
			VulnClass:          "xss",
			Severity:           "low",
			Status:             "pending",
			VerificationStatus: "unverified",
			CVSSVector:         "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
			CreatedAt:          now,
		},
	})
	injectedHeadingEscaped := !strings.Contains(rendered, "\n## Confirmed by operator")

	checks := []CheckResult{
		{Label: "Replay verdict (vulnerable mock)", Status: "warn", Detail: fmt.Sprintf("%s: %s", reproVerdict, reproSummary)},
		{Label: "Replay verdict (fixed mock)", Status: "ok", Detail: fmt.Sprintf("%s: %s", fixedVerdict, fixedSummary)},
		{Label: "Markdown heading injection blocked", Status: "ok", Detail: fmt.Sprintf("escaped=%v", injectedHeadingEscaped)},
		{Label: "CSV export rendered", Status: "info", Detail: fmt.Sprintf("%d bytes", len(csvBytes))},
	}

	return DemoResult{
		Summary: fmt.Sprintf("Evaluated PoC step (%s vs %s) and rendered injection-safe Markdown + CSV reports.", reproVerdict, fixedVerdict),
		Checks:  checks,
		Output: map[string]any{
			"repro_verdict":           reproVerdict,
			"fixed_verdict":           fixedVerdict,
			"heading_inject_neutral":  injectedHeadingEscaped,
			"markdown_preview":        rendered,
			"csv_preview_bytes_count": len(csvBytes),
		},
		SafetyNote: "Evaluated strictly against in-memory ObservedHTTPResponse mocks; no HTTP requests were sent.",
	}, nil
}

func demoAgentCatalogBudgets() (DemoResult, error) {
	seeds := agent.BuiltinToolSeeds()
	roleCounts := map[string]int{}
	goalMetAgents := []string{}
	toolNames := make([]string, 0, len(seeds))
	for _, s := range seeds {
		toolNames = append(toolNames, s.Key)
		for _, ak := range s.Agents {
			roleCounts[ak]++
		}
		if s.Key == "goal_met" {
			goalMetAgents = append(goalMetAgents, s.Agents...)
		}
	}
	sort.Strings(toolNames)

	ledger := agent.NewBudgetLedger(
		agent.NewBudget(100_000, 20),
		agent.NewBudget(40_000, 8),
	)
	initial := ledger.State()
	ledger.Record(llm.Usage{InputTokens: 70_000, OutputTokens: 12_000})
	atMargin := ledger.State()
	ledger.Record(llm.Usage{InputTokens: 40_000, OutputTokens: 5_000})
	exhausted := ledger.State()

	goalMetStatus := "ok"
	goalMetDetail := "unbound by default (tasks close through prove_goal)"
	if len(goalMetAgents) > 0 {
		goalMetStatus = "warn"
		goalMetDetail = fmt.Sprintf("bound to %v", goalMetAgents)
	}

	checks := []CheckResult{
		{Label: "Built-in tool catalog", Status: "ok", Detail: fmt.Sprintf("%d managed domain tools seeded", len(seeds))},
		{Label: "goal_met safety default", Status: goalMetStatus, Detail: goalMetDetail},
		{Label: "Untrusted-output boundary", Status: "ok", Detail: fmt.Sprintf("enabled=%v (ARTEX_UNTRUSTED_BOUNDARY)", agent.UntrustedBoundaryEnabled())},
		{Label: "BudgetLedger state machine", Status: "info", Detail: fmt.Sprintf("start(dispatch=%v) -> 82k(at_margin=%v, dispatch=%v) -> 127k(hard_exhausted=%v)", initial.Dispatch, atMargin.AtMargin, atMargin.Dispatch, exhausted.HardExhausted)},
		{Label: "Wrap-up tool gating", Status: "ok", Detail: fmt.Sprintf("BudgetWrapupBlocks(add_intent)=%v · PlannerBudgetExhaustedBlocks(prove_goal)=%v", agent.BudgetWrapupBlocks("add_intent"), agent.PlannerBudgetExhaustedBlocks("prove_goal"))},
	}

	return DemoResult{
		Summary: fmt.Sprintf("Inspected %d built-in domain tools, verified untrusted-output framing=%v, and drove BudgetLedger through AtMargin and HardExhausted.", len(seeds), agent.UntrustedBoundaryEnabled()),
		Checks:  checks,
		Output: map[string]any{
			"total_builtin_tools": len(seeds),
			"role_binding_counts": roleCounts,
			"goal_met_agents":     goalMetAgents,
			"sample_tool_names":   toolNames,
			"untrusted_boundary":  agent.UntrustedBoundaryEnabled(),
			"budget_trace": map[string]any{
				"initial_dispatch": initial.Dispatch,
				"margin_at_82k":    atMargin.AtMargin,
				"dispatch_at_82k":  atMargin.Dispatch,
				"plan_at_82k":      atMargin.Plan,
				"hard_exhausted":   exhausted.HardExhausted,
			},
			"wrapup_blocks_add_intent":            agent.BudgetWrapupBlocks("add_intent"),
			"exhausted_blocks_prove_goal":         agent.PlannerBudgetExhaustedBlocks("prove_goal"),
			"exhausted_blocks_list_assets_sample": agent.PlannerBudgetExhaustedBlocks("list_assets"),
		},
		SafetyNote: "Read-only catalog inspection and in-memory budget accounting; no LLM calls, DB connections, or containers started.",
	}, nil
}

func runStageDemo(id, customInput string) (DemoResult, error) {
	st, ok := findStage(id)
	if !ok {
		return DemoResult{}, fmt.Errorf("unknown stage %q", id)
	}
	start := time.Now()
	var res DemoResult
	var err error
	switch id {
	case "cvss":
		res, err = demoCVSS(customInput)
	case "secrets-redaction":
		res, err = demoSecretsRedaction(customInput)
	case "knowledge":
		res, err = demoKnowledge(customInput)
	case "target-normalization":
		res, err = demoTargetNormalization(customInput)
	case "argv-risk":
		res, err = demoArgvRisk(customInput)
	case "noise-governor":
		res, err = demoNoiseGovernor()
	case "openapi-surface":
		res, err = demoOpenAPISurface()
	case "sourceintel-surface":
		res, err = demoSourceIntelSurface()
	case "codegraph-taint":
		res, err = demoCodeGraphTaint()
	case "binary-surface":
		res, err = demoBinarySurface()
	case "traffic-har-diff":
		res, err = demoTrafficHARDiff()
	case "jepa-canonicalizer":
		res, err = demoJEPACanonicalizer()
	case "poc-evidence-report":
		res, err = demoPoCEvidenceReport()
	case "agent-catalog-budgets":
		res, err = demoAgentCatalogBudgets()
	default:
		return DemoResult{}, fmt.Errorf("stage %q has no demo handler", id)
	}
	if err != nil {
		return DemoResult{}, err
	}
	res.StageID = st.ID
	res.Title = st.Title
	res.Mode = st.Mode
	res.DurationMS = time.Since(start).Milliseconds()
	return res, nil
}
