package internal

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/GoCodeAlone/workflow-plugin-security-scanner/internal/contracts"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
)

// Local deliberate dogfood only; compile this test into a disposable test
// executable from the exact reviewed candidate, not the published plugin.
// The provisioner independently verifies the official tool and fresh database.
func TestGrypeRealTypedDogfood(t *testing.T) {
	tool := os.Getenv("SCANNER_DOGFOOD_GRYPE")
	expected := os.Getenv("SCANNER_DOGFOOD_GRYPE_SHA256")
	root := os.Getenv("SCANNER_DOGFOOD_ROOT")
	repo := os.Getenv("SCANNER_DOGFOOD_PUBLIC_REPO")
	if !filepath.IsAbs(tool) || !filepath.IsAbs(root) || !filepath.IsAbs(repo) || len(expected) != 64 {
		t.Fatal("exact real-tool dogfood custody is required")
	}
	f, err := os.Open(tool)
	if err != nil {
		t.Fatal("verified tool unavailable")
	}
	h := sha256.New()
	_, err = io.Copy(h, f)
	closeErr := f.Close()
	if err != nil || closeErr != nil || hex.EncodeToString(h.Sum(nil)) != expected {
		t.Fatal("verified tool digest changed")
	}
	gotTool, err := exec.LookPath("grype")
	if err != nil || !strings.EqualFold(gotTool, tool) {
		t.Fatal("typed adapter would not select verified Grype")
	}
	type directMatch struct {
		Vulnerability struct {
			ID       string `json:"id"`
			Severity string `json:"severity"`
		} `json:"vulnerability"`
		Related []struct {
			ID string `json:"id"`
		} `json:"relatedVulnerabilities"`
	}
	type directReport struct {
		Matches []directMatch `json:"matches"`
		Source  struct {
			Type string `json:"type"`
		} `json:"source"`
		Descriptor struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"descriptor"`
	}
	writeSBOM := func(name, components string) string {
		t.Helper()
		p := filepath.Join(root, name+".json")
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal("owned SBOM birth failed")
		}
		_, err = io.WriteString(f, `{"bomFormat":"CycloneDX","specVersion":"1.5","version":1,"components":`+components+`}`)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatal("owned SBOM write failed")
		}
		return "sbom:" + p
	}
	positive := writeSBOM("known-vulnerable", `[{"type":"library","name":"lodash","version":"4.17.20","purl":"pkg:npm/lodash@4.17.20"}]`)
	empty := writeSBOM("empty", `[]`)
	for _, tc := range []struct {
		name, target, sourceKind string
		known, empty             bool
	}{
		{"known-vulnerable", positive, "sbom-file", true, false},
		{"empty-control", empty, "sbom-file", false, true},
		{"public-owned-repository", "dir:" + repo, "directory", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			raw, err := exec.CommandContext(ctx, tool, "-o", "json", "--quiet", "--", tc.target).Output()
			if err != nil {
				t.Fatal("direct official Grype command refused")
			}
			var direct directReport
			if err := json.Unmarshal(raw, &direct); err != nil || direct.Matches == nil || direct.Source.Type != tc.sourceKind || direct.Descriptor.Name != "grype" || direct.Descriptor.Version != "0.124.0" {
				t.Fatal("direct official Grype report incomplete or wrong tool/source")
			}
			var directIDs []string
			gate := true
			known := false
			for _, m := range direct.Matches {
				severity := strings.ToLower(m.Vulnerability.Severity)
				switch severity {
				case "critical", "high":
					gate = false
				case "medium", "low", "negligible", "info":
				default:
					t.Fatal("direct report unexpected severity")
				}
				if severity == "negligible" {
					severity = "info"
				}
				if m.Vulnerability.ID == "" {
					t.Fatal("direct report missing finding identity")
				}
				directIDs = append(directIDs, m.Vulnerability.ID+"|"+severity)
				ids := []string{m.Vulnerability.ID}
				for _, related := range m.Related {
					ids = append(ids, related.ID)
				}
				for _, id := range ids {
					if (id == "CVE-2021-23337" || id == "GHSA-35jh-r3h4-6jhm") && (severity == "high" || severity == "critical") {
						known = true
					}
				}
			}
			if tc.known && (!known || gate) {
				t.Fatal("database lacks expected known-positive finding")
			}
			if tc.empty && (len(direct.Matches) != 0 || !gate) {
				t.Fatal("empty control did not prove actual no findings")
			}
			typed, err := typedDepsScan()(ctx, sdk.TypedStepRequest[*contracts.DepsScanConfig, *contracts.DepsScanInput]{
				Config: &contracts.DepsScanConfig{Scanner: "grype", SourcePath: tc.target, FailOnSeverity: "high"},
			})
			if err != nil || typed == nil || typed.Output == nil {
				t.Fatal("production typed adapter refused official report")
			}
			if typed.Output.GetScanner() != "grype" || typed.Output.GetPassedGate() != gate {
				t.Fatal("typed scanner or gate differs from actual report")
			}
			var typedIDs []string
			for _, finding := range typed.Output.GetFindings() {
				typedIDs = append(typedIDs, finding.GetRuleId()+"|"+finding.GetSeverity())
			}
			sort.Strings(directIDs)
			sort.Strings(typedIDs)
			if !reflect.DeepEqual(directIDs, typedIDs) {
				t.Fatal("typed findings differ from actual direct report")
			}
			t.Logf("verified direct and typed Grype: findings=%d passed_gate=%t known_positive=%t", len(directIDs), gate, known)
		})
	}
}
