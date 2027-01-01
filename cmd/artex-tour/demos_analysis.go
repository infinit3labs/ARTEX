package main

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/binaryintel"
	"github.com/Autumn-27/artex/codegraph"
	"github.com/Autumn-27/artex/openapi"
	"github.com/Autumn-27/artex/sourceintel"
)

func demoOpenAPISurface() (DemoResult, error) {
	const sampleSpec = `{
  "openapi": "3.0.3",
  "info": { "title": "ARTEX Tour Catalogue API", "version": "1.0.0" },
  "servers": [{ "url": "https://lab.example.test/api" }],
  "components": {
    "securitySchemes": {
      "bearerAuth": { "type": "http", "scheme": "bearer" }
    },
    "schemas": {
      "ExternalRef": { "$ref": "https://evil.example.invalid/schema.json" }
    }
  },
  "security": [{ "bearerAuth": [] }],
  "paths": {
    "/health": {
      "get": {
        "operationId": "getHealth",
        "security": [],
        "responses": {
          "200": {
            "description": "ok",
            "content": { "application/json": { "schema": { "type": "object", "properties": { "status": { "type": "string" } } } } }
          }
        }
      }
    },
    "/orders/{id}": {
      "get": {
        "operationId": "getOrder",
        "parameters": [
          { "name": "id", "in": "path", "required": true, "schema": { "type": "integer" } },
          { "name": "api_key", "in": "header", "required": false, "schema": { "type": "string", "example": "DEMO_NOT_REAL" } }
        ],
        "responses": {
          "200": {
            "description": "order",
            "content": { "application/json": { "schema": { "type": "object", "properties": { "owner": { "type": "string" }, "total": { "type": "number" } } } } }
          }
        }
      }
    },
    "/external": {
      "post": {
        "operationId": "extRef",
        "requestBody": { "$ref": "#/components/schemas/ExternalRef" },
        "responses": { "200": { "description": "ok" } }
      }
    }
  }
}`

	spec, err := openapi.Parse([]byte(sampleSpec), openapi.Limits{})
	if err != nil {
		return DemoResult{}, err
	}

	var publicOps, authOps int
	for _, op := range spec.Operations {
		if op.Public {
			publicOps++
		} else {
			authOps++
		}
	}
	checks := []CheckResult{
		{Label: "Parsed format", Status: "ok", Detail: fmt.Sprintf("%s %s · %d operations (%d public, %d protected)", spec.Format, spec.Version, spec.OperationsTotal, publicOps, authOps)},
		{Label: "External $ref blocked", Status: "blocked", Detail: fmt.Sprintf("listed %v without fetching", spec.ExternalRefs)},
	}
	for _, op := range spec.Operations {
		for _, p := range op.Parameters {
			if p.HasExample {
				checks = append(checks, CheckResult{
					Label:  fmt.Sprintf("Credential example flag on %s %s", op.Method, op.Path),
					Status: "warn",
					Detail: fmt.Sprintf("parameter %q (%s) carries an example/default; value is never stored", p.Name, p.In),
				})
			}
		}
	}

	return DemoResult{
		Summary:    fmt.Sprintf("Flattened %d OpenAPI operations offline, flagged credential example metadata, and refused %d external $ref(s).", spec.OperationsTotal, len(spec.ExternalRefs)),
		Checks:     checks,
		Output:     spec,
		SafetyNote: "openapi.Parse never opens files or URLs and bounds input bytes, JSON nodes, nesting depth, and field counts.",
	}, nil
}

func demoSourceIntelSurface() (DemoResult, error) {
	dir, err := os.MkdirTemp("", "artex-tour-sourceintel-*")
	if err != nil {
		return DemoResult{}, err
	}
	defer os.RemoveAll(dir)

	sampleGo := `package main

import (
	"database/sql"
	"net/http"
	"os/exec"
)

func getUser(db *sql.DB, w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	query := "SELECT name FROM users WHERE id = " + id
	_, _ = db.Query(query)
	_ = exec.Command("sh", "-c", id)
	const demoHeader = "Authorization: Bearer sk-exampleFAKE1234567890abcdef"
	_, _ = w.Write([]byte(demoHeader[:2]))
}

func main() {
	http.HandleFunc("/api/users", func(w http.ResponseWriter, r *http.Request) {
		getUser(nil, w, r)
	})
}
`
	if err := os.WriteFile(filepath.Join(dir, "server.go"), []byte(sampleGo), 0o600); err != nil {
		return DemoResult{}, err
	}
	// Place a symlink pointing outside the sample directory to verify rejection.
	_ = os.Symlink(filepath.Dir(dir), filepath.Join(dir, "escape-link"))

	surface, err := sourceintel.ExtractDir(dir, sourceintel.ExtractOptions{
		RepoName: "tour-synthetic-app",
		MaxFiles: 50,
	})
	if err != nil {
		return DemoResult{}, err
	}

	checks := []CheckResult{
		{
			Label:  "Static scan stats",
			Status: "ok",
			Detail: fmt.Sprintf("scanned=%d skipped=%d symlinks_rejected=%d", surface.Stats.FilesScanned, surface.Stats.FilesSkipped, surface.Stats.SymlinksRejected),
		},
		{
			Label:  "Routes discovered",
			Status: "info",
			Detail: fmt.Sprintf("%d route(s) extracted", len(surface.Routes)),
		},
	}
	for _, sink := range surface.Sinks {
		checks = append(checks, CheckResult{
			Label:  fmt.Sprintf("Sink: %s (%s:%d)", sink.Kind, sink.File, sink.Line),
			Status: "warn",
			Detail: sink.Snippet,
		})
	}

	return DemoResult{
		Summary:    fmt.Sprintf("Scanned synthetic temp repo (%d route(s), %d redacted sink(s), %d symlink(s) rejected).", len(surface.Routes), len(surface.Sinks), surface.Stats.SymlinksRejected),
		Checks:     checks,
		Output:     surface,
		SafetyNote: "Created a disposable temp directory containing synthetic code, scanned it offline without execution, and deleted it immediately.",
	}, nil
}

func demoCodeGraphTaint() (DemoResult, error) {
	src := &codegraph.Source{
		Files: []codegraph.File{
			{
				Path: "app/handlers.go",
				Content: `package app

import (
	"database/sql"
	"net/http"
)

func HandleSearch(db *sql.DB, r *http.Request) {
	q := r.URL.Query().Get("q")
	runUnsafe(db, q)
}

func HandleSafe(db *sql.DB, r *http.Request) {
	q := r.URL.Query().Get("q")
	clean := sanitizeQuery(q)
	runUnsafe(db, clean)
}

func sanitizeQuery(s string) string {
	return s
}

func runUnsafe(db *sql.DB, q string) {
	_, _ = db.Query("SELECT * FROM items WHERE name = " + q)
}
`,
			},
		},
	}

	ctx := context.Background()
	ix := codegraph.Build(ctx, src, codegraph.Limits{})
	syms := ix.FindSymbols(codegraph.SymbolQuery{Query: "runUnsafe", Limit: 10})
	callers, err := ix.Graph(codegraph.GraphQuery{Symbol: "runUnsafe", Direction: "callers", MaxDepth: 2})
	if err != nil {
		return DemoResult{}, err
	}
	slice, err := ix.Slice(ctx, codegraph.SliceQuery{
		Sources:    []string{"r.URL.Query"},
		Sinks:      []string{"db.Query"},
		Sanitizers: []string{"sanitizeQuery"},
		MaxDepth:   3,
		Limit:      10,
	})
	if err != nil {
		return DemoResult{}, err
	}

	checks := []CheckResult{
		{
			Label:  "Symbol index",
			Status: "ok",
			Detail: fmt.Sprintf("files=%d calls=%d matching_symbols=%d", syms.Files, syms.Calls, syms.Total),
		},
		{
			Label:  "Callers of runUnsafe",
			Status: "info",
			Detail: fmt.Sprintf("%d caller node(s), %d edge(s)", len(callers.Nodes), len(callers.Edges)),
		},
		{
			Label:  "Open taint paths",
			Status: "warn",
			Detail: fmt.Sprintf("%d path(s) reach db.Query without sanitizeQuery", slice.PathsTotal),
		},
		{
			Label:  "Blocked (sanitized) paths",
			Status: "ok",
			Detail: fmt.Sprintf("%d path(s) stopped by sanitizeQuery", slice.BlockedTotal),
		},
	}

	return DemoResult{
		Summary: fmt.Sprintf("Built in-memory Go call graph (%d calls): found %d open taint path(s) and %d sanitizer-blocked path(s).", syms.Calls, slice.PathsTotal, slice.BlockedTotal),
		Checks:  checks,
		Output: map[string]any{
			"symbols": syms,
			"callers": callers,
			"taint":   slice,
		},
		SafetyNote: "In-memory source parsing only — nothing compiled, executed, or downloaded. Missing static edges never prove safety.",
	}, nil
}

// buildSyntheticELF creates a tiny, valid, non-executable ELF64 image strictly
// in memory with an executable GNU stack flag and synthetic strings so
// binaryintel.Analyze can be demonstrated without committing any binary blob.
func buildSyntheticELF() []byte {
	const (
		ehSize = 64
		phSize = 56
		phNum  = 2 // PT_LOAD + PT_GNU_STACK (RWX to illustrate weak NX detection)
		shSize = 64
		shNum  = 2 // SHT_NULL + .rodata
	)
	rodata := []byte("https://lab.example.test/internal/status\x00Authorization: Bearer sk-exampleFAKE000123456789\x00\x00")

	// Layout:
	// [0..64) ELF header
	// [64..176) 2 program headers
	// [176..176+len(rodata)) synthetic .rodata bytes
	// [shOff..) 2 section headers (we keep shstrndx=0 to stay tiny and valid)
	roOff := ehSize + phNum*phSize
	roEnd := roOff + len(rodata)
	pad := (8 - (roEnd % 8)) % 8
	shOff := roEnd + pad
	total := shOff + shNum*shSize

	buf := make([]byte, total)
	copy(buf[:4], []byte{0x7f, 'E', 'L', 'F'})
	buf[4] = byte(elf.ELFCLASS64)
	buf[5] = byte(elf.ELFDATA2LSB)
	buf[6] = byte(elf.EV_CURRENT)
	buf[7] = byte(elf.ELFOSABI_LINUX)

	le := binary.LittleEndian
	le.PutUint16(buf[16:18], uint16(elf.ET_EXEC))
	le.PutUint16(buf[18:20], uint16(elf.EM_X86_64))
	le.PutUint32(buf[20:24], 1)
	le.PutUint64(buf[24:32], 0x400000)
	le.PutUint64(buf[32:40], ehSize)
	le.PutUint64(buf[40:48], uint64(shOff))
	le.PutUint16(buf[52:54], ehSize)
	le.PutUint16(buf[54:56], phSize)
	le.PutUint16(buf[56:58], phNum)
	le.PutUint16(buf[58:60], shSize)
	le.PutUint16(buf[60:62], shNum)
	le.PutUint16(buf[62:64], 0)

	// PH 0: PT_LOAD (r-x) covering header + rodata
	ph0 := buf[ehSize : ehSize+phSize]
	le.PutUint32(ph0[0:4], uint32(elf.PT_LOAD))
	le.PutUint32(ph0[4:8], uint32(elf.PF_R|elf.PF_X))
	le.PutUint64(ph0[8:16], 0)
	le.PutUint64(ph0[16:24], 0x400000)
	le.PutUint64(ph0[24:32], 0x400000)
	le.PutUint64(ph0[32:40], uint64(roEnd))
	le.PutUint64(ph0[40:48], uint64(roEnd))
	le.PutUint64(ph0[48:56], 0x1000)

	// PH 1: PT_GNU_STACK (rw-x) so NX reports absent
	ph1 := buf[ehSize+phSize : ehSize+2*phSize]
	le.PutUint32(ph1[0:4], uint32(elf.PT_GNU_STACK))
	le.PutUint32(ph1[4:8], uint32(elf.PF_R|elf.PF_W|elf.PF_X))
	le.PutUint64(ph1[48:56], 16)

	copy(buf[roOff:roEnd], rodata)

	// SH 1: SHT_PROGBITS holding the synthetic strings
	sh1 := buf[shOff+shSize : shOff+2*shSize]
	le.PutUint32(sh1[4:8], uint32(elf.SHT_PROGBITS))
	le.PutUint64(sh1[8:16], uint64(elf.SHF_ALLOC))
	le.PutUint64(sh1[16:24], 0x400000+uint64(roOff))
	le.PutUint64(sh1[24:32], uint64(roOff))
	le.PutUint64(sh1[32:40], uint64(len(rodata)))
	le.PutUint64(sh1[48:56], 1)

	return buf
}

func demoBinarySurface() (DemoResult, error) {
	img := buildSyntheticELF()
	surface, err := binaryintel.Analyze(bytes.NewReader(img), int64(len(img)), binaryintel.Options{})
	if err != nil {
		return DemoResult{}, err
	}

	checks := []CheckResult{
		{
			Label:  "Artifact identity",
			Status: "ok",
			Detail: fmt.Sprintf("format=%s size=%dB sha256=%s…", surface.Format, surface.Size, surface.SHA256[:16]),
		},
	}
	if len(surface.Images) > 0 {
		im := surface.Images[0]
		var weak []string
		for _, c := range im.Hardening {
			if c.State == binaryintel.Absent || c.State == binaryintel.Partial {
				weak = append(weak, c.Name+"="+c.State)
			}
		}
		checks = append(checks, CheckResult{
			Label:  fmt.Sprintf("Image %s/%d-bit (%s)", im.Arch, im.Bits, im.Type),
			Status: "info",
			Detail: fmt.Sprintf("linking=%s symbols=%s hardening_checks=%d", im.Linking, im.Symbols, len(im.Hardening)),
		})
		if len(weak) > 0 {
			checks = append(checks, CheckResult{
				Label:  "Hardening gaps detected",
				Status: "warn",
				Detail: strings.Join(weak, ", "),
			})
		}
	}
	checks = append(checks, CheckResult{
		Label:  "Embedded endpoints & redacted secrets",
		Status: "info",
		Detail: fmt.Sprintf("endpoints=%d secrets=%d", len(surface.Endpoints), len(surface.Secrets)),
	})

	return DemoResult{
		Summary:    fmt.Sprintf("Inspected synthetic %d-byte ELF64 header in memory (format=%s, endpoints=%d, secrets=%d) without executing it.", len(img), surface.Format, len(surface.Endpoints), len(surface.Secrets)),
		Checks:     checks,
		Output:     surface,
		SafetyNote: "Constructed purely in memory — nothing written to disk, unpacked, disassembled, or executed.",
	}, nil
}
