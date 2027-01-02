package internal

import (
	"context"
	"os"
	"testing"

	"github.com/GoCodeAlone/workflow-plugin-security-scanner/internal/contracts"
	sdk "github.com/GoCodeAlone/workflow/plugin/external/sdk"
	"google.golang.org/protobuf/types/known/anypb"
)

func TestProductionScannerRejectsSyntheticConfiguration(t *testing.T) {
	argsPath := scannerCommandFixture(t)
	scannerFixtureResponse(t, argsPath, scannerCleanSemgrep, 0)
	for _, key := range []string{"sast_backend", "container_backend", "deps_backend"} {
		t.Run(key, func(t *testing.T) {
			if m, err := newScannerModule("fixture", map[string]any{key: "mock", "mock_passed": true}); err == nil || m != nil {
				t.Error("production selected synthetic gate backend")
			}
		})
	}
	for _, cfg := range []map[string]any{{"mock_passed": true}, {"mock_findings": []any{map[string]any{"rule_id": "fixture"}}}} {
		if m, err := newScannerModule("fixture", cfg); err == nil || m != nil {
			t.Error("production accepted deprecated synthetic configuration")
		}
	}
	provider := NewSecurityScannerPlugin().(sdk.TypedModuleProvider)
	for _, cfg := range []*contracts.ScannerModuleConfig{
		{SastBackend: "mock"},
		{MockPassed: true},
		{MockFindings: []*contracts.Finding{{RuleId: "fixture"}}},
	} {
		input, err := anypb.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if m, err := provider.CreateTypedModule("security.scanner", "fixture", input); err == nil || m != nil {
			t.Error("typed production module accepted synthetic configuration")
		}
	}
	for _, typ := range []string{"step.sast_scan", "step.container_scan", "step.deps_scan"} {
		t.Run(typ, func(t *testing.T) {
			s, err := newScanStep(typ, "fixture", map[string]any{"scanner": "mock"})
			if err != nil {
				t.Fatal(err)
			}
			if result, err := s.Execute(context.Background(), nil, nil, nil, nil, nil); err == nil || result != nil {
				t.Error("legacy production step accepted mock")
			}
		})
	}
	if out, err := typedSASTScan()(context.Background(), sdk.TypedStepRequest[*contracts.SASTScanConfig, *contracts.SASTScanInput]{Config: &contracts.SASTScanConfig{Scanner: "mock"}}); err == nil || out != nil {
		t.Error("typed SAST accepted mock")
	}
	if out, err := typedContainerScan()(context.Background(), sdk.TypedStepRequest[*contracts.ContainerScanConfig, *contracts.ContainerScanInput]{Config: &contracts.ContainerScanConfig{Scanner: "mock"}}); err == nil || out != nil {
		t.Error("typed container accepted mock")
	}
	if out, err := typedDepsScan()(context.Background(), sdk.TypedStepRequest[*contracts.DepsScanConfig, *contracts.DepsScanInput]{Config: &contracts.DepsScanConfig{Scanner: "mock"}}); err == nil || out != nil {
		t.Error("typed dependencies accepted mock")
	}
	if _, err := os.Stat(argsPath); !os.IsNotExist(err) {
		t.Error("rejected synthetic selection reached a scanner command")
	}
}
