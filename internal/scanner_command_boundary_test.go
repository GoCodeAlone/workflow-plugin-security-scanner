package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-security-scanner/internal/contracts"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
)

// A test-owned executable exercises the actual command boundary, not a fake
// parser return. It is not evidence that any real upstream scanner ran.
func TestMain(m *testing.M) {
	name := strings.TrimSuffix(filepath.Base(os.Args[0]), ".exe")
	if os.Getenv("WORKFLOW_SCANNER_TEST_CHILD") == "1" && (name == "semgrep" || name == "trivy" || name == "grype") {
		args, err := json.Marshal(os.Args[1:])
		if err != nil || os.WriteFile(os.Getenv("WORKFLOW_SCANNER_TEST_ARGS"), args, 0o600) != nil {
			os.Exit(97)
		}
		code, err := strconv.Atoi(os.Getenv("WORKFLOW_SCANNER_TEST_EXIT"))
		if err != nil {
			os.Exit(98)
		}
		fmt.Print(os.Getenv("WORKFLOW_SCANNER_TEST_REPORT"))
		os.Exit(code)
	}
	os.Exit(m.Run())
}

func scannerCommandFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"semgrep", "trivy", "grype"} {
		name := tool
		if runtime.GOOS == "windows" {
			name += ".exe"
		}
		in, err := os.Open(self)
		if err != nil {
			t.Fatal(err)
		}
		out, err := os.OpenFile(filepath.Join(dir, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o700)
		if err != nil {
			in.Close()
			t.Fatal(err)
		}
		_, copyErr := io.Copy(out, in)
		inErr, outErr := in.Close(), out.Close()
		if copyErr != nil || inErr != nil || outErr != nil {
			t.Fatal("copy owned scanner fixture")
		}
	}
	t.Setenv("PATH", dir)
	t.Setenv("WORKFLOW_SCANNER_TEST_CHILD", "1")
	args := filepath.Join(dir, "args.json")
	t.Setenv("WORKFLOW_SCANNER_TEST_ARGS", args)
	return args
}

func scannerFixtureResponse(t *testing.T, argsPath, report string, exit int) {
	t.Helper()
	if err := os.Remove(argsPath); err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	t.Setenv("WORKFLOW_SCANNER_TEST_REPORT", report)
	t.Setenv("WORKFLOW_SCANNER_TEST_EXIT", strconv.Itoa(exit))
}

const scannerCleanSemgrep = `{"version":"1.190.0","results":[],"errors":[],"paths":{"scanned":["fixture.go"]}}`
const scannerCleanTrivy = `{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"go.mod","Class":"lang-pkgs"}]}`
const scannerCleanTrivyImage = `{"SchemaVersion":2,"ArtifactName":"fixture:inert","ArtifactType":"container_image","Results":[{"Target":"fixture:inert","Class":"os-pkgs"}]}`
const scannerCleanGrype = `{"matches":[],"source":{"type":"directory","target":"fixture"},"descriptor":{"name":"grype","version":"0.124.0"}}`
const scannerHighTrivy = `{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"go.mod","Class":"lang-pkgs","Vulnerabilities":[{"VulnerabilityID":"TEST-HIGH","PkgName":"inert","InstalledVersion":"1.0.0","Severity":"HIGH"}]}]}`

func TestRealScannerCommandAndReportBoundary(t *testing.T) {
	argsPath := scannerCommandFixture(t)
	type scannerCall struct {
		name  string
		clean string
		scan  func(string) (*ScanOutput, error)
	}
	calls := []scannerCall{
		{"semgrep", scannerCleanSemgrep, func(threshold string) (*ScanOutput, error) {
			return (&semgrepBackend{}).ScanSAST(context.Background(), SASTOpts{Scanner: "semgrep", SourcePath: "fixture", Rules: []string{"rules.yml"}, FailOnSeverity: threshold})
		}},
		{"trivy-fs", scannerCleanTrivy, func(threshold string) (*ScanOutput, error) {
			return (&trivyBackend{}).ScanDeps(context.Background(), DepsOpts{Scanner: "trivy", SourcePath: "fixture", FailOnSeverity: threshold})
		}},
		{"trivy-image", scannerCleanTrivyImage, func(threshold string) (*ScanOutput, error) {
			return (&trivyBackend{}).ScanContainer(context.Background(), ContainerOpts{Scanner: "trivy", TargetImage: "fixture:inert", SeverityThreshold: threshold})
		}},
		{"grype", scannerCleanGrype, func(threshold string) (*ScanOutput, error) {
			return (&grypeBackend{}).ScanDeps(context.Background(), DepsOpts{Scanner: "grype", SourcePath: "fixture", FailOnSeverity: threshold})
		}},
	}
	for _, call := range calls {
		t.Run(call.name, func(t *testing.T) {
			scannerFixtureResponse(t, argsPath, call.clean, 0)
			got, err := call.scan("high")
			if err != nil || got == nil || !got.PassedGate || len(got.Findings) != 0 {
				t.Fatalf("valid zero findings report: %v %v", got, err)
			}
			for _, tc := range []struct {
				name   string
				report string
				exit   int
			}{
				{"nonzero-with-clean-json", call.clean, 1},
				{"nonzero-with-clean-json-two", call.clean, 2},
				{"empty", "", 0},
				{"null", "null", 0},
				{"empty-object", "{}", 0},
				{"truncated", "{", 0},
				{"trailing-document", call.clean + "{}", 0},
			} {
				t.Run(tc.name, func(t *testing.T) {
					scannerFixtureResponse(t, argsPath, tc.report, tc.exit)
					if got, err := call.scan("high"); err == nil || got != nil {
						t.Fatalf("incomplete/refused scan returned observation: %v %v", got, err)
					}
				})
			}
			t.Run("unknown-threshold-before-command", func(t *testing.T) {
				scannerFixtureResponse(t, argsPath, call.clean, 0)
				if got, err := call.scan("hihg"); err == nil || got != nil {
					t.Fatalf("invalid threshold returned observation: %v %v", got, err)
				}
				if _, err := os.Stat(argsPath); !os.IsNotExist(err) {
					t.Fatal("invalid threshold reached scanner process")
				}
			})
		})
	}
	t.Run("semgrep-error-and-no-coverage", func(t *testing.T) {
		for i, report := range []string{
			`{"version":"1.190.0","results":[],"errors":[{"message":"parse failed"}],"paths":{"scanned":["fixture.go"]}}`,
			`{"version":"1.190.0","results":[],"errors":[],"paths":{"scanned":[]}}`,
			`{"version":"1.190.0","errors":[],"paths":{"scanned":["fixture.go"]}}`,
		} {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				scannerFixtureResponse(t, argsPath, report, 0)
				if got, err := (&semgrepBackend{}).ScanSAST(context.Background(), SASTOpts{SourcePath: "fixture", FailOnSeverity: "high"}); err == nil || got != nil {
					t.Fatalf("incomplete Semgrep accepted: %v %v", got, err)
				}
			})
		}
	})
	t.Run("semgrep-severity", func(t *testing.T) {
		const report = `{"version":"1.190.0","results":[{"check_id":"TEST","path":"fixture.go","start":{"line":1},"extra":{"severity":"ERROR","message":"inert"}}],"errors":[],"paths":{"scanned":["fixture.go"]}}`
		scannerFixtureResponse(t, argsPath, report, 0)
		got, err := (&semgrepBackend{}).ScanSAST(context.Background(), SASTOpts{SourcePath: "fixture", FailOnSeverity: "medium"})
		if err != nil || got == nil || got.PassedGate || got.Summary.High != 1 {
			t.Fatalf("Semgrep ERROR must normalize high and fail MEDIUM: %v %v", got, err)
		}
		scannerFixtureResponse(t, argsPath, strings.ReplaceAll(report, "ERROR", "UNKNOWN"), 0)
		if got, err := (&semgrepBackend{}).ScanSAST(context.Background(), SASTOpts{SourcePath: "fixture", FailOnSeverity: "high"}); err == nil || got != nil {
			t.Fatalf("unknown Semgrep severity accepted: %v %v", got, err)
		}
	})
	t.Run("trivy-target-census-and-severity", func(t *testing.T) {
		for i, report := range []string{
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem"}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[]}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"","Class":"lang-pkgs"}]}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"container_image","Results":[{"Target":"fixture","Class":"lang-pkgs"}]}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"go.mod","Class":"lang-pkgs","Vulnerabilities":null}]}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"secret.txt","Class":"secret"}]}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"go.mod"}]}`,
			`{"SchemaVersion":2,"ArtifactName":"fixture","ArtifactType":"filesystem","Results":[{"Target":"go.mod","Class":"lang-pkgs"},{"Target":"secret.txt","Class":"secret"}]}`,
			strings.ReplaceAll(scannerHighTrivy, "HIGH", "UNKNOWN"),
		} {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				scannerFixtureResponse(t, argsPath, report, 0)
				if got, err := (&trivyBackend{}).ScanDeps(context.Background(), DepsOpts{SourcePath: "fixture", FailOnSeverity: "medium"}); err == nil || got != nil {
					t.Fatalf("incomplete Trivy accepted: %v %v", got, err)
				}
			})
		}
		scannerFixtureResponse(t, argsPath, scannerHighTrivy, 0)
		got, err := (&trivyBackend{}).ScanDeps(context.Background(), DepsOpts{SourcePath: "fixture", FailOnSeverity: "medium"})
		if err != nil || got == nil || got.PassedGate || got.Summary.High != 1 {
			t.Fatalf("HIGH must fail MEDIUM gate: %v %v", got, err)
		}
		raw, err := os.ReadFile(argsPath)
		if err != nil {
			t.Fatal(err)
		}
		var args []string
		if err := json.Unmarshal(raw, &args); err != nil {
			t.Fatal(err)
		}
		for _, arg := range args {
			if arg == "--severity" {
				t.Fatal("Trivy must not hide intermediate severity findings")
			}
		}
	})
	t.Run("grype-complete-report", func(t *testing.T) {
		for i, report := range []string{
			`{"matches":null,"source":{"type":"directory","target":"fixture"},"descriptor":{"name":"grype","version":"0.124.0"}}`,
			`{"matches":[]}`,
			`{"matches":[{"vulnerability":{"id":"TEST","severity":"Unknown"},"artifact":{"name":"inert","version":"1"}}],"source":{"type":"directory","target":"fixture"},"descriptor":{"name":"grype","version":"0.124.0"}}`,
		} {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				scannerFixtureResponse(t, argsPath, report, 0)
				if got, err := (&grypeBackend{}).ScanDeps(context.Background(), DepsOpts{SourcePath: "fixture", FailOnSeverity: "high"}); err == nil || got != nil {
					t.Fatalf("incomplete Grype accepted: %v %v", got, err)
				}
			})
		}
	})
	t.Run("grype-source-kind-and-shape", func(t *testing.T) {
		for i, source := range []string{
			`{"type":"directory","target":false}`,
			`{"type":"directory","target":0}`,
			`{"type":"directory","target":{}}`,
			`{"type":"directory","target":""}`,
			`{"type":"directory","target":" "}`,
			`{"type":"unknown","target":"unknown"}`,
			`{"type":"bogus","target":"fixture"}`,
			`{"type":"image","target":"fixture"}`,
			`{"type":"image","target":{}}`,
			`{"type":"oci-model","target":{"imageID":false}}`,
		} {
			t.Run(fmt.Sprintf("invalid-%d", i), func(t *testing.T) {
				report := `{"matches":[],"source":` + source + `,"descriptor":{"name":"grype","version":"0.124.0"}}`
				scannerFixtureResponse(t, argsPath, report, 0)
				if got, err := (&grypeBackend{}).ScanDeps(context.Background(), DepsOpts{SourcePath: "fixture", FailOnSeverity: "high"}); err == nil || got != nil {
					t.Fatalf("invalid Grype source accepted: %v %v", got, err)
				}
			})
		}
		for _, kind := range []string{"directory", "file", "sbom-file", "purl", "cpe", "zarf-package", "snap", "image", "oci-model"} {
			t.Run("valid-"+kind, func(t *testing.T) {
				var target string
				switch kind {
				case "image":
					target = `{"imageID":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`
				case "oci-model":
					target = `{"manifestDigest":"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}`
				case "directory":
					target = `"fixture"`
				case "file":
					target = `"fixture.tar"`
				case "sbom-file":
					target = `"fixture.cdx.json"`
				case "purl":
					target = `"pkg:npm/lodash@4.17.20"`
				case "cpe":
					target = `"cpe:2.3:a:lodash:lodash:4.17.20:*:*:*:*:*:*:*"`
				case "zarf-package":
					target = `"fixture.tar.zst"`
				case "snap":
					target = `"fixture@1.0"`
				}
				report := `{"matches":[],"source":{"type":"` + kind + `","target":` + target + `},"descriptor":{"name":"grype","version":"0.124.0"}}`
				scannerFixtureResponse(t, argsPath, report, 0)
				got, err := (&grypeBackend{}).ScanDeps(context.Background(), DepsOpts{SourcePath: "fixture", FailOnSeverity: "high"})
				if err != nil || got == nil || !got.PassedGate || len(got.Findings) != 0 {
					t.Fatalf("valid Grype source refused: %v %v", got, err)
				}
			})
		}
	})
	t.Run("grype-known-negligible", func(t *testing.T) {
		const report = `{"matches":[{"vulnerability":{"id":"TEST","severity":"Negligible"},"artifact":{"name":"inert","version":"1"}}],"source":{"type":"directory","target":"fixture"},"descriptor":{"name":"grype","version":"0.124.0"}}`
		scannerFixtureResponse(t, argsPath, report, 0)
		got, err := (&grypeBackend{}).ScanDeps(context.Background(), DepsOpts{SourcePath: "fixture", FailOnSeverity: "high"})
		if err != nil || got == nil || !got.PassedGate || got.Summary.Info != 1 || len(got.Findings) != 1 || got.Findings[0].Severity != "info" {
			t.Fatalf("Grype Negligible is a known informational severity: %v %v", got, err)
		}
	})
}

func TestScannerConfiguredIdentityIsAuthoritative(t *testing.T) {
	argsPath := scannerCommandFixture(t)
	t.Run("typed-config", func(t *testing.T) {
		scannerFixtureResponse(t, argsPath, scannerCleanSemgrep, 0)
		got, err := typedSASTScan()(context.Background(), sdk.TypedStepRequest[*contracts.SASTScanConfig, *contracts.SASTScanInput]{
			Config:  &contracts.SASTScanConfig{Scanner: "semgrep", SourcePath: "fixture"},
			Current: map[string]any{"scanner": "mock"},
		})
		if err != nil || got == nil || got.Output == nil || got.Output.GetScanner() != "semgrep" {
			t.Fatalf("configured real scan overwritten by prior state: %v %v", got, err)
		}
		if _, err := os.Stat(argsPath); err != nil {
			t.Fatal("configured scanner subprocess did not execute")
		}
	})
	t.Run("legacy-config", func(t *testing.T) {
		scannerFixtureResponse(t, argsPath, scannerCleanSemgrep, 0)
		step, err := newScanStep("step.sast_scan", "scan", map[string]any{"scanner": "semgrep", "source_path": "fixture"})
		if err != nil {
			t.Fatal(err)
		}
		result, err := step.Execute(context.Background(), nil, nil, map[string]any{"scanner": "mock"}, nil, nil)
		if err != nil || result == nil || result.Output["scanner"] != "semgrep" {
			t.Fatalf("legacy configured real scan overwritten: %v %v", result, err)
		}
	})
	t.Run("no-default-mock", func(t *testing.T) {
		scannerFixtureResponse(t, argsPath, scannerCleanSemgrep, 0)
		if got, err := typedSASTScan()(context.Background(), sdk.TypedStepRequest[*contracts.SASTScanConfig, *contracts.SASTScanInput]{
			Current: map[string]any{"scanner": "mock"},
		}); err == nil || got != nil {
			t.Fatalf("unconfigured step silently selected mock: %v %v", got, err)
		}
		if _, err := os.Stat(argsPath); !os.IsNotExist(err) {
			t.Fatal("unconfigured scan reached scanner subprocess")
		}
	})
	t.Run("module-configured", func(t *testing.T) {
		m, err := newScannerModule("scan", map[string]any{})
		if err != nil {
			t.Fatal(err)
		}
		if got, err := m.InvokeMethod("ScanSAST", map[string]any{"scanner": "mock", "source_path": "fixture"}); err == nil || got != nil {
			t.Fatalf("implicit mock module accepted: %v %v", got, err)
		}
	})
	t.Run("mock-label", func(t *testing.T) {
		if got, err := (&mockBackend{passed: true}).ScanSAST(context.Background(), SASTOpts{Scanner: "semgrep"}); err != nil || got == nil || got.Scanner != "mock" {
			t.Fatalf("mock result impersonates real scanner: %v %v", got, err)
		}
	})
}
