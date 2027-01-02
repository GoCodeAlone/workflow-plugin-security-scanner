//go:build linux

// Cross-version transport qualification fixture for exact immutable Workflow
// v0.83.0 source. The companion test covers ordinary full engine registration.
package external

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/GoCodeAlone/modular"
	"github.com/GoCodeAlone/workflow/module"
	pb "github.com/GoCodeAlone/workflow/plugin/external/proto"
	"google.golang.org/protobuf/types/known/anypb"
)

const scannerCompatName = "workflow-plugin-security-scanner"
const scannerCompatVersion = "0.0.1"

// The coordinator supplies externally observed exact artifact hashes. There is
// no fallback, executable search, download or plugin registration.
func ScannerCompatCopy(t *testing.T, pathVar, hashVar, dest string, limit int64, mode os.FileMode) {
	t.Helper()
	path, digest := os.Getenv(pathVar), os.Getenv(hashVar)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || !regexp.MustCompile(`^[a-f0-9]{64}$`).MatchString(digest) {
		t.Fatalf("missing or invalid %s/%s custody", pathVar, hashVar)
	}
	canonical, err := filepath.EvalSymlinks(path)
	if err != nil || canonical != path {
		t.Fatalf("%s is not an exact physical path", pathVar)
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() <= 0 || info.Size() > limit {
		t.Fatalf("%s is not a bounded regular input", pathVar)
	}
	in, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	held, err := in.Stat()
	if err != nil || !os.SameFile(info, held) || held.Size() != info.Size() {
		t.Fatal("input identity changed")
	}
	out, err := os.OpenFile(dest, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		t.Fatal(err)
	}
	hash := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(out, hash), io.LimitReader(in, limit+1))
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil || n != info.Size() || fmt.Sprintf("%x", hash.Sum(nil)) != digest {
		t.Fatal("exact input bytes not proved")
	}
	after, err := in.Stat()
	if err != nil || !os.SameFile(held, after) || after.Size() != n {
		t.Fatal("held input identity changed")
	}
}

// ScannerCompatFixture returns the exact public synthetic input copied into
// the hosted owner's isolated mount. The command adapter never mounts the
// checkout or host root.
func ScannerCompatFixture(t *testing.T) string {
	t.Helper()
	root := os.Getenv("SCANNER_COMPAT_FIXTURE_ROOT")
	if !filepath.IsAbs(root) || filepath.Clean(root) != root {
		t.Fatal("missing exact real scanner fixture root")
	}
	canonical, err := filepath.EvalSymlinks(root)
	if err != nil || canonical != root {
		t.Fatal("invalid real scanner fixture root")
	}
	return root
}

func TestScannerCrossVersionHost(t *testing.T) {
	root := t.TempDir()
	fixture := ScannerCompatFixture(t)
	t.Chdir(root)
	plugins := filepath.Join(root, "plugins")
	dir := filepath.Join(plugins, scannerCompatName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, scannerCompatName)
	manifest := filepath.Join(dir, "plugin.json")
	ScannerCompatCopy(t, "SCANNER_COMPAT_BINARY", "SCANNER_COMPAT_BINARY_SHA256", bin, 1<<30, 0o700)
	ScannerCompatCopy(t, "SCANNER_COMPAT_MANIFEST", "SCANNER_COMPAT_MANIFEST_SHA256", manifest, 1<<20, 0o600)
	raw, err := os.ReadFile(manifest)
	if err != nil {
		t.Fatal(err)
	}
	var declared struct {
		Name             string `json:"name"`
		Version          string `json:"version"`
		MinEngineVersion string `json:"minEngineVersion"`
	}
	if err := json.Unmarshal(raw, &declared); err != nil || declared.Name != scannerCompatName || declared.Version != scannerCompatVersion || declared.MinEngineVersion != "0.83.0" {
		t.Fatal("wrong exact staged manifest identity or floor")
	}

	lock := func(digest string) {
		t.Helper()
		body := fmt.Sprintf("plugins:\n  %s:\n    sha256: %s\n", scannerCompatName, digest)
		if err := os.WriteFile(filepath.Join(root, ".wfctl.yaml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manager := NewExternalPluginManager(plugins, log.New(io.Discard, "", 0))
	defer manager.Shutdown()
	names, err := manager.DiscoverPlugins()
	if err != nil || !reflect.DeepEqual(names, []string{scannerCompatName}) {
		t.Fatalf("exact discovery: %v %v", names, err)
	}
	t.Run("wrong-pinned-hash", func(t *testing.T) {
		lock(strings.Repeat("0", 64))
		if _, err := manager.LoadPlugin(scannerCompatName); err == nil || !strings.Contains(err.Error(), "integrity check failed") || manager.IsLoaded(scannerCompatName) {
			t.Fatal("incorrect lock hash was not rejected before load")
		}
	})
	lock(os.Getenv("SCANNER_COMPAT_BINARY_SHA256"))
	a, err := manager.LoadPlugin(scannerCompatName)
	if err != nil {
		t.Fatal(err)
	}
	child := manager.clients[scannerCompatName]
	defer func() {
		if manager.IsLoaded(scannerCompatName) {
			if err := manager.UnloadPlugin(scannerCompatName); err != nil {
				t.Errorf("unload: %v", err)
			}
		}
		if manager.IsLoaded(scannerCompatName) || child == nil || !child.Exited() {
			t.Error("manager child did not settle")
		}
	}()
	if child == nil || child.Exited() || !manager.IsLoaded(scannerCompatName) {
		t.Fatal("real manager did not retain a live plugin child")
	}
	if a.Name() != scannerCompatName || a.Version() != scannerCompatVersion {
		t.Fatalf("runtime identity %q %q", a.Name(), a.Version())
	}
	reg := a.ContractRegistry()
	if a.ContractRegistryError() != nil || reg == nil || len(reg.Contracts) != 7 || reg.FileDescriptorSet == nil || len(reg.FileDescriptorSet.File) != 1 {
		t.Fatal("strict contract registry not obtained from actual plugin")
	}
	for _, c := range reg.Contracts {
		if c.Mode != pb.ContractMode_CONTRACT_MODE_STRICT_PROTO {
			t.Fatal("non-strict registry entry")
		}
	}
	if len(a.TriggerFactories()) != 0 {
		t.Fatal("unexpected trigger capability")
	}
	mods, steps := a.ModuleFactories(), a.StepFactories()
	if len(mods) != 1 || mods["security.scanner"] == nil || len(steps) != 3 || steps["step.sast_scan"] == nil || steps["step.container_scan"] == nil || steps["step.deps_scan"] == nil {
		t.Fatal("unexpected real module/step capability inventory")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	app := modular.NewStdApplication(nil, slog.New(slog.NewTextHandler(io.Discard, nil)))

	t.Run("module-service-lifecycle", func(t *testing.T) {
		m := mods["security.scanner"]("synthetic", map[string]any{
			"sast_backend": "semgrep", "container_backend": "trivy", "deps_backend": "grype",
			"_config_dir": root,
		})
		remote, ok := m.(*SecurityScannerRemoteModule)
		if !ok {
			t.Fatal("old factory did not construct its real remote scanner wrapper")
		}
		defer func() {
			if err := remote.Destroy(); err != nil {
				t.Errorf("destroy module: %v", err)
			}
		}()
		if err := remote.RegisterConfig(app); err != nil {
			t.Fatal(err)
		}
		if err := remote.Init(app); err != nil {
			t.Fatal(err)
		}
		if err := remote.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := remote.Stop(ctx); err != nil {
				t.Errorf("stop module: %v", err)
			}
		}()
		var service module.SecurityScannerProvider
		if err := app.GetService("security-scanner", &service); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			name     string
			positive bool
		}{{"positive", true}, {"clean", false}} {
			t.Run(tc.name, func(t *testing.T) {
				got, err := service.ScanSAST(ctx, module.SASTScanOpts{
					Scanner: "semgrep", SourcePath: filepath.Join(fixture, tc.name),
					Rules: []string{filepath.Join(fixture, "rule.yml")}, FailOnSeverity: "high",
				})
				if err != nil || got == nil || got.Scanner != "semgrep" || got.PassedGate == tc.positive {
					t.Fatalf("real Semgrep service observation: %v %v", got, err)
				}
				if tc.positive {
					if got.Summary.High != 1 || len(got.Findings) != 1 || !strings.HasSuffix(got.Findings[0].RuleID, "fixture-rule") {
						t.Fatal("known positive not observed by real upstream tool")
					}
				} else if len(got.Findings) != 0 {
					t.Fatal("clean fixture returned findings")
				}
			})
		}
		// Other declared transport methods must refuse the retired fake label.
		// Real Grype dependency execution is independently qualified in the
		// existing public dogfood; this historic host fixture does not claim
		// an actual Trivy container scan.
		if got, err := service.ScanContainer(ctx, module.ContainerScanOpts{Scanner: "mock", TargetImage: "fixture:inert"}); err == nil || got != nil || !strings.Contains(err.Error(), "does not match configured scanner") {
			t.Fatal("historical container invocation did not refuse fake scanner")
		}
		if got, err := service.ScanDeps(ctx, module.DepsScanOpts{Scanner: "mock", SourcePath: fixture}); err == nil || got != nil || !strings.Contains(err.Error(), "does not match configured scanner") {
			t.Fatal("historical dependency invocation did not refuse fake scanner")
		}

	})

	t.Run("invalid-types-config", func(t *testing.T) {
		if _, err := steps["step.sast_scan"]("bad-config", map[string]any{"scanner": "semgrep", "unsupported_field": true}, app); err == nil {
			t.Fatal("unknown strict config accepted")
		}
		resp, err := a.client.client.CreateStep(ctx, &pb.CreateStepRequest{Type: "step.unknown.synthetic", Name: "bad-type"})
		if err != nil || resp == nil || resp.Error != `security-scanner plugin: unknown step type "step.unknown.synthetic"` || resp.HandleId != "" {
			t.Fatalf("unknown step application refusal not proved: %v %v", resp, err)
		}
		resp, err = a.client.client.CreateStep(ctx, &pb.CreateStepRequest{
			Type: "step.sast_scan",
			Name: "bad-wire-config",
			TypedConfig: &anypb.Any{
				TypeUrl: "type.googleapis.com/workflow.plugins.security_scanner.v1.SASTScanConfig",
				Value:   []byte{0x0a, 0xff},
			},
		})
		if err != nil || resp == nil || !strings.Contains(resp.Error, "typed config") || resp.HandleId != "" {
			t.Fatalf("malformed typed Any application refusal not proved: %v %v", resp, err)
		}
	})

	for _, scenario := range []struct {
		name          string
		withConfigDir bool
	}{
		{"direct-config", false},
		{"engine-file-config", true},
	} {
		t.Run(scenario.name, func(t *testing.T) {
			for _, tc := range []struct {
				typ, name string
				positive  bool
			}{
				{"step.sast_scan", "positive", true}, {"step.sast_scan", "clean", false},
				{"step.container_scan", "retired-container", false}, {"step.deps_scan", "retired-deps", false},
			} {
				t.Run(tc.name, func(t *testing.T) {
					cfg := map[string]any{"scanner": "semgrep", "source_path": `{{ index .steps "prior" "path" }}`, "rules": []string{filepath.Join(fixture, "rule.yml")}, "fail_on_severity": "high"}
					if tc.typ != "step.sast_scan" {
						cfg = map[string]any{"scanner": "mock"}
						if tc.typ == "step.container_scan" {
							cfg["target_image"] = "fixture:inert"
						} else {
							cfg["source_path"] = fixture
						}
					}
					// Preserve the exact historical ordinary file config injection.
					if scenario.withConfigDir {
						cfg["_config_dir"] = root
					}
					obj, err := steps[tc.typ]("synthetic-step", cfg, app)
					if err != nil {
						t.Fatal(err)
					}
					step, ok := obj.(*RemoteStep)
					if !ok {
						t.Fatal("old factory did not construct real RemoteStep")
					}
					defer func() {
						if err := step.Destroy(); err != nil {
							t.Errorf("destroy step: %v", err)
						}
					}()
					pc := module.NewPipelineContext(map[string]any{"scanner": "mock"}, nil)
					pc.StepOutputs["prior"] = map[string]any{"path": filepath.Join(fixture, tc.name)}
					got, err := step.Execute(ctx, pc)
					if tc.typ != "step.sast_scan" {
						if err == nil || got != nil || !strings.Contains(err.Error(), "unsupported scanner") {
							t.Fatal("historical fake step not explicitly refused")
						}
						return
					}
					if err != nil || got == nil || got.Output["scanner"] != "semgrep" || got.Stop {
						t.Fatalf("real old typed execution: %v %v", got, err)
					}
					// The historical protojson adapter omits proto3 false. A
					// positive must also carry its exact finding, not merely
					// an omitted boolean. Clean requires explicit true.
					passed, _ := got.Output["passed_gate"].(bool)
					findings, _ := got.Output["findings"].([]any)
					if passed == tc.positive {
						t.Fatal("historical real scanner gate mismatch")
					}
					if tc.positive {
						if len(findings) != 1 {
							t.Fatal("historical positive finding missing")
						}
						f, ok := findings[0].(map[string]any)
						id, _ := f["rule_id"].(string)
						if !ok || !strings.HasSuffix(id, "fixture-rule") {
							t.Fatal("historical positive identity mismatch")
						}
					} else if len(findings) != 0 {
						t.Fatal("historical clean fixture returned findings")
					}
				})
			}
		})
	}
}
