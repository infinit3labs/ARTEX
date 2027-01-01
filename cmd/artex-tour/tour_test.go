package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllStageDemosRunCleanly(t *testing.T) {
	if len(tourStages) < 10 {
		t.Fatalf("expected comprehensive progressive tour, got %d stages", len(tourStages))
	}
	seen := map[string]bool{}
	prevTier := 0
	for i, s := range tourStages {
		if seen[s.ID] {
			t.Fatalf("duplicate stage id %q", s.ID)
		}
		seen[s.ID] = true
		if s.Order != i+1 {
			t.Fatalf("stage %q order=%d, want %d", s.ID, s.Order, i+1)
		}
		if s.Tier < prevTier {
			t.Fatalf("stage %q tier=%d decreased from %d", s.ID, s.Tier, prevTier)
		}
		prevTier = s.Tier
		if s.SafeUse.LabMode == "" || s.SafeUse.Authorization == "" || len(s.SafeUse.Controls) == 0 || len(s.SafeUse.Boundaries) == 0 {
			t.Fatalf("stage %q is missing safe-use guidance", s.ID)
		}

		res, err := runStageDemo(s.ID, "")
		if err != nil {
			t.Fatalf("stage %q failed: %v", s.ID, err)
		}
		if res.StageID != s.ID || res.Summary == "" || len(res.Checks) == 0 || res.SafetyNote == "" {
			t.Fatalf("stage %q returned incomplete result: %+v", s.ID, res)
		}
		if _, err := json.Marshal(res); err != nil {
			t.Fatalf("stage %q output is not JSON-serializable: %v", s.ID, err)
		}
	}
}

func TestReferencedPathsExist(t *testing.T) {
	repoRoot := filepath.Join("..", "..")
	checkPath := func(owner, rel string) {
		t.Helper()
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		if _, err := os.Stat(full); err != nil {
			t.Errorf("%s references missing path %q: %v", owner, rel, err)
		}
	}
	for _, s := range tourStages {
		for _, p := range s.SourceFiles {
			checkPath("stage "+s.ID, p)
		}
		for _, d := range s.Docs {
			checkPath("stage "+s.ID, d)
		}
	}
	for _, area := range codebaseFeatureMap {
		for _, p := range area.Paths {
			checkPath("feature "+area.Name, p)
		}
		if area.TourStageID != "" {
			if _, ok := findStage(area.TourStageID); !ok {
				t.Errorf("feature %q links to unknown stage %q", area.Name, area.TourStageID)
			}
		}
	}
}

func TestCustomInputsAreSafe(t *testing.T) {
	res, err := runStageDemo("cvss", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P")
	if err != nil {
		t.Fatal(err)
	}
	if res.Checks[0].Status != "blocked" {
		t.Fatalf("expected temporal vector rejection, got %+v", res.Checks[0])
	}

	// Ensure secrets-redaction masks the custom password and never echoes it raw.
	secret := "VeryFakeTourPassword98765"
	res, err = runStageDemo("secrets-redaction", "postgres://tour:"+secret+"@db.example/app")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(res)
	if strings.Contains(string(raw), secret) {
		t.Fatalf("redaction demo leaked raw secret in output: %s", raw)
	}

	// Ensure target-normalization rejects obfuscated loopback.
	res, err = runStageDemo("target-normalization", "http://0x7f000001:8080/admin")
	if err != nil {
		t.Fatal(err)
	}
	if res.Checks[0].Status != "blocked" {
		t.Fatalf("expected obfuscated loopback to be blocked, got %+v", res.Checks[0])
	}

	// Ensure argv-risk never executes commands and scores shell injection text cleanly.
	marker := filepath.Join(t.TempDir(), "must-not-exist")
	res, err = runStageDemo("argv-risk", "touch "+marker+" && rm -rf /tmp/x")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatalf("argv-risk executed command!")
	}
	if res.Checks[0].Status != "blocked" {
		t.Fatalf("expected destructive pattern to score high/blocked, got %+v", res.Checks[0])
	}
}

func TestHTTPHandlerGuards(t *testing.T) {
	const allowedHost = "127.0.0.1:43210"
	h := newTourHandler(allowedHost)

	// 1. Valid GET / and /api/tour include security headers.
	req := httptest.NewRequest(http.MethodGet, "http://"+allowedHost+"/", nil)
	req.Host = allowedHost
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET / status=%d", rec.Code)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing nosniff header")
	}
	if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'self'") {
		t.Fatalf("unexpected CSP: %q", rec.Header().Get("Content-Security-Policy"))
	}

	// 2. Host mismatch (DNS rebinding) rejected.
	req = httptest.NewRequest(http.MethodGet, "http://evil.test/api/tour", nil)
	req.Host = "evil.test"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for mismatched Host, got %d", rec.Code)
	}

	// 3. Cross-origin POST rejected.
	req = httptest.NewRequest(http.MethodPost, "http://"+allowedHost+"/api/stages/cvss/run", bytes.NewBufferString(`{}`))
	req.Host = allowedHost
	req.Header.Set("Origin", "https://attacker.example")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for cross-origin POST, got %d", rec.Code)
	}

	// 4. Oversized body rejected.
	big := `{"input":"` + strings.Repeat("a", maxBodyBytes+100) + `"}`
	req = httptest.NewRequest(http.MethodPost, "http://"+allowedHost+"/api/stages/cvss/run", bytes.NewBufferString(big))
	req.Host = allowedHost
	req.Header.Set("Origin", "http://"+allowedHost)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for oversized POST, got %d", rec.Code)
	}

	// 5. Unknown stage returns 404.
	req = httptest.NewRequest(http.MethodPost, "http://"+allowedHost+"/api/stages/does-not-exist/run", bytes.NewBufferString(`{}`))
	req.Host = allowedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown stage, got %d", rec.Code)
	}

	// 6. Unknown JSON field rejected.
	req = httptest.NewRequest(http.MethodPost, "http://"+allowedHost+"/api/stages/cvss/run", bytes.NewBufferString(`{"extra":1}`))
	req.Host = allowedHost
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for unknown field, got %d", rec.Code)
	}

	// 7. Same-origin valid POST succeeds.
	req = httptest.NewRequest(http.MethodPost, "http://"+allowedHost+"/api/stages/cvss/run", bytes.NewBufferString(`{"input":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"}`))
	req.Host = allowedHost
	req.Header.Set("Origin", "http://"+allowedHost)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for valid POST, got %d: %s", rec.Code, rec.Body.String())
	}
}
