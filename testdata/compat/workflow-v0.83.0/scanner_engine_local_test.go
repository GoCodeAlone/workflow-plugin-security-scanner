//go:build linux

package external_test

import (
	"context"
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/GoCodeAlone/modular"
	"github.com/GoCodeAlone/workflow"
	"github.com/GoCodeAlone/workflow/config"
	"github.com/GoCodeAlone/workflow/plugin/external"
	"github.com/GoCodeAlone/workflow/plugins/all"
)

// Exercise the ordinary engine registration and file-config path, not merely
// the external transport. The scanner must not collide with a default plugin.
func TestScannerNormalEngineRegistration(t *testing.T) {
	const name = "workflow-plugin-security-scanner"
	root := t.TempDir()
	fixture := external.ScannerCompatFixture(t)
	t.Chdir(root)
	plugins := filepath.Join(root, "plugins")
	dir := filepath.Join(plugins, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	external.ScannerCompatCopy(t, "SCANNER_COMPAT_BINARY", "SCANNER_COMPAT_BINARY_SHA256", filepath.Join(dir, name), 1<<30, 0o700)
	external.ScannerCompatCopy(t, "SCANNER_COMPAT_MANIFEST", "SCANNER_COMPAT_MANIFEST_SHA256", filepath.Join(dir, "plugin.json"), 1<<20, 0o600)
	lock := fmt.Sprintf("plugins:\n  %s:\n    sha256: %s\n", name, os.Getenv("SCANNER_COMPAT_BINARY_SHA256"))
	if err := os.WriteFile(filepath.Join(root, ".wfctl.yaml"), []byte(lock), 0o600); err != nil {
		t.Fatal(err)
	}

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	app := modular.NewStdApplication(nil, logger)
	engine := workflow.NewStdEngine(app, logger)
	if err := all.LoadAll(engine); err != nil {
		t.Fatalf("ordinary default plugin load: %v", err)
	}
	if engine.PluginLoader().ModuleFactories()["security.scanner"] != nil {
		t.Fatal("default plugins still own the external scanner module type")
	}

	manager := external.NewExternalPluginManager(plugins, log.New(io.Discard, "", 0))
	defer manager.Shutdown()
	manager.SetCallbackServer(external.NewCallbackServer(
		func(triggerType, action string, data map[string]any) error {
			return engine.TriggerWorkflow(context.Background(), triggerType, action, data)
		},
		nil,
		log.New(io.Discard, "", 0),
	))
	names, err := manager.DiscoverPlugins()
	if err != nil || !reflect.DeepEqual(names, []string{name}) {
		t.Fatalf("exact discovery: %v %v", names, err)
	}
	adapter, err := manager.LoadPlugin(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := engine.LoadPlugin(adapter); err != nil {
		t.Fatalf("ordinary external registration without override: %v", err)
	}
	if engine.PluginLoader().ModuleFactories()["security.scanner"] == nil {
		t.Fatal("external scanner factory not registered")
	}

	path := filepath.Join(root, "workflow.yaml")
	yaml := fmt.Sprintf(`
modules:
  - name: synthetic-scanner
    type: security.scanner
    config:
      sast_backend: semgrep
      container_backend: trivy
      deps_backend: grype
pipelines:
  scanner-compat:
    trigger:
      type: manual
    steps:
      - name: positive
        type: step.sast_scan
        config:
          scanner: semgrep
          source_path: %q
          rules: [%q]
          fail_on_severity: high
      - name: clean
        type: step.sast_scan
        config:
          scanner: semgrep
          source_path: %q
          rules: [%q]
          fail_on_severity: high
`, filepath.Join(fixture, "positive"), filepath.Join(fixture, "rule.yml"), filepath.Join(fixture, "clean"), filepath.Join(fixture, "rule.yml"))
	if err := os.WriteFile(path, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.LoadFromFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConfigDir != root {
		t.Fatal("real file loader did not retain config directory")
	}
	if err := engine.BuildFromConfig(cfg); err != nil {
		t.Fatalf("ordinary engine file configuration: %v", err)
	}
	if _, ok := engine.GetApp().GetModule("synthetic-scanner").(*external.SecurityScannerRemoteModule); !ok {
		t.Fatal("ordinary engine did not construct the external scanner module")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	defer func() {
		stop, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := engine.Stop(stop); err != nil {
			t.Errorf("ordinary engine stop: %v", err)
		}
	}()
	if err := engine.Start(ctx); err != nil {
		t.Fatal(err)
	}
	pc, err := engine.ExecutePipelineContext(ctx, "scanner-compat", map[string]any{"scanner": "mock"})
	if err != nil || pc == nil {
		t.Fatalf("ordinary engine pipeline: %v", err)
	}
	for _, tc := range []struct {
		name   string
		passed bool
	}{{"positive", false}, {"clean", true}} {
		out := pc.StepOutputs[tc.name]
		passed, _ := out["passed_gate"].(bool)
		findings, _ := out["findings"].([]any)
		if out["scanner"] != "semgrep" || passed != tc.passed {
			t.Fatalf("actual external real Semgrep step %s did not produce expected gate: %v", tc.name, out)
		}
		if !tc.passed {
			if len(findings) != 1 {
				t.Fatal("ordinary positive finding missing")
			}
			f, ok := findings[0].(map[string]any)
			id, _ := f["rule_id"].(string)
			if !ok || !strings.HasSuffix(id, "fixture-rule") {
				t.Fatal("ordinary positive identity mismatch")
			}
		} else if len(findings) != 0 {
			t.Fatal("ordinary clean fixture returned findings")
		}
	}
}
