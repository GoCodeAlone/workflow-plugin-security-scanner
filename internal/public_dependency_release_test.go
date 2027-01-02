package internal

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func TestPublicDependencyReleaseCredentials(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	root := filepath.Join(filepath.Dir(file), "..")
	for _, path := range []string{".github/workflows/ci.yml", ".github/workflows/release.yml", ".goreleaser.yml"} {
		t.Run(path, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(path)))
			if err != nil {
				t.Fatal(err)
			}
			content := string(raw)
			for _, violation := range publicDependencyCredentialViolations(content) {
				t.Errorf("public Go dependency fetch must not use %s", violation)
			}
			if path != ".goreleaser.yml" && (strings.Contains(content, "go-version-file:") || strings.Count(content, "go-version: '1.27.5'") != 1 || strings.Count(content, "GOTOOLCHAIN: local") != 1) {
				t.Error("owner workflow must use the verified Go 1.27.5 compiler without automatic switching")
			}
			var required []string
			switch path {
			case ".github/workflows/ci.yml":
				if strings.Contains(content, "secrets.GITHUB_TOKEN") || strings.Count(content, "persist-credentials: false") != 1 {
					t.Error("CI checkout must not retain dependency credentials")
				}
				required = []string{
					"permissions:\n  contents: read",
					"go build ./...",
					"go test ./... -v -race -count=1",
				}
			case ".github/workflows/release.yml":
				if strings.Contains(content, "${{ github.ref_name }}") || strings.Count(content, `--tag "$GITHUB_REF_NAME"`) != 2 {
					t.Error("release tag must be shell-quoted environment data at both contract checks, never interpolated into shell source")
				}
				if strings.Count(content, `"$RUNNER_TEMP/wfctl-bin/wfctl" plugin `) != 4 || strings.Contains(content, "          wfctl plugin ") || strings.Count(content, "a0cb54574ef42b6beed88f2b70fb9cb01bd29f8579b0bb6e44b49d626051b8a4") != 5 {
					t.Error("all four contract, native, and archive verifier invocations must use the exact pinned owned binary and recheck its digest")
				}
				if strings.Contains(content, "gh release edit") || strings.Contains(content, "draft=false") || strings.Contains(content, "skipping verify-capabilities") || strings.Contains(content, "tar --gzip") {
					t.Error("release workflow must produce a qualified draft without publishing or skipping the native gate")
				}
				for _, order := range [][2]string{
					{"--preflight", "plugin validate-contract --for-publish"},
					{"--preflight", "args: release --clean"},
					{"args: release --clean", "plugin verify-capabilities --binary"},
					{"plugin verify-capabilities --binary", "--release-dir . ."},
					{"--release-dir . .", "Verify exact packaged archive custody"},
					{"Verify exact packaged archive custody", "--postdraft"},
					{"--postdraft", "Persist draft custody receipt"},
					{"Verify exact immutable published release", "event-type: plugin-release"},
				} {
					first, second := strings.Index(content, order[0]), strings.Index(content, order[1])
					if first < 0 || second <= first {
						t.Errorf("release gate order must preserve %q before %q", order[0], order[1])
					}
				}
				if strings.Count(content, "persist-credentials: false") != 1 || strings.Count(content, "secrets.GITHUB_TOKEN") != 1 || strings.Count(content, "GH_TOKEN: ${{ github.token }}") != 3 {
					t.Error("release checkout or scoped release-token uses changed")
				}
				required = []string{
					"contents: write",
					"fetch-depth: 0",
					"GoCodeAlone/setup-wfctl@4e13a33aa45854f7f457847b02c6ee86e1e51ea0",
					"version: v0.104.0",
					"install-dir: ${{ runner.temp }}/wfctl-bin",
					"use-cache: 'false'",
					"token: ''",
					"skip-update: true",
					"plugin verify-release-archives --plan dist/release-custody/plan.json .",
					"archives:6,members:24,metadata:2",
					"plugin validate-contract --for-publish",
					"plugin verify-capabilities --binary",
					"--release-dir . .",
					"args: release --clean",
					"GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}",
					"bash .github/scripts/qualify-release-draft.sh --preflight",
					"bash .github/scripts/qualify-release-draft.sh --postdraft",
					"if-no-files-found: error",
					"types: [published]",
					"github.event_name == 'release'",
					".immutable == true",
					"token: ${{ secrets.repo_dispatch_token }}",
					"event-type: plugin-release",
				}
			case ".goreleaser.yml":
				required = []string{
					"GOWORK=off go mod tidy",
					"plugin.contracts.json",
					"CGO_ENABLED=0",
					"GOWORK=off",
					"draft: true",
					"checksums.txt",
				}
			}
			for _, want := range required {
				if !strings.Contains(content, want) {
					t.Errorf("existing CI or release contract missing %q", want)
				}
			}
		})
	}
}

func TestPublicDependencyCredentialViolations(t *testing.T) {
	for _, tc := range []struct {
		name    string
		content string
		want    int
	}{
		{"public", "run: go mod tidy", 0},
		{"scoped-public-asset", "Authorization: token ${{ secrets.GITHUB_TOKEN }}", 0},
		{"scoped-publish", "GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}", 0},
		{"private", "GOPRIVATE: github.com/GoCodeAlone/*", 1},
		{"sumdb", "GONOSUMDB: github.com/GoCodeAlone/*", 1},
		{"sumcheck", "GONOSUMCHECK: github.com/GoCodeAlone/*", 1},
		{"proxy", "GONOPROXY: github.com/GoCodeAlone/*", 1},
		{"global-rewrite", "git config --global url.credential.insteadOf https://github.com/", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := len(publicDependencyCredentialViolations(tc.content)); got != tc.want {
				t.Fatalf("violations = %d, want %d", got, tc.want)
			}
		})
	}
}

func publicDependencyCredentialViolations(content string) []string {
	content = strings.ToLower(content)
	var violations []string
	for _, name := range []string{"goprivate", "gonosumdb", "gonosumcheck", "gonoproxy", "insteadof"} {
		if strings.Contains(content, name) {
			violations = append(violations, name)
		}
	}
	return violations
}

func TestAdvertisedEngineCompatibilityWorkflow(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", ".github", "workflows", "historical-host-compat.yml"))
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	const triggers = "on:\n  pull_request:\n    branches: [master]\n  push:\n    branches: [master]\n\npermissions:\n  contents: read\n"
	if strings.Count(content, triggers) != 1 || strings.Count(content, "\non:\n") != 1 ||
		strings.Contains(content, "workflow_dispatch:") || strings.Contains(content, "pull_request_target:") ||
		strings.Contains(content, "contents: write") || strings.Contains(content, "${{ secrets.") {
		t.Fatal("advertised host compatibility must run on normal PR/main pushes with only read permissions")
	}
	const selector = "-run '^TestScanner(CrossVersionHost|NormalEngineRegistration)$' || status=$?"
	const final = "          go_env \"$work/old\" \"$old_go\" clean -modcache\n          exit \"$status\"\n"
	if strings.Count(content, selector) != 1 || strings.Count(content, "|| status=$?") != 1 ||
		strings.Count(content, "exit \"$status\"") != 2 || !strings.HasSuffix(content, final) {
		t.Fatal("both real host tests must run with one exact captured status and final exit")
	}
}

func TestCanonicalReleaseMetadata(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "plugin.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Name, Version, MinEngineVersion string
		Downloads                       []struct {
			OS, Arch, URL string
		}
	}
	if err := json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Name != "workflow-plugin-security-scanner" || !regexp.MustCompile(`^[1-9][0-9]*\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`).MatchString(manifest.Version) || manifest.MinEngineVersion != "0.83.0" || len(manifest.Downloads) != 6 {
		t.Fatalf("canonical plugin release identity or supported engine mismatch")
	}
	seen := map[string]bool{}
	for _, download := range manifest.Downloads {
		target := download.OS + "-" + download.Arch
		want := "https://github.com/GoCodeAlone/workflow-plugin-security-scanner/releases/download/v" + manifest.Version + "/workflow-plugin-security-scanner-" + target + ".tar.gz"
		if seen[target] || download.URL != want {
			t.Fatalf("duplicate platform or noncanonical release URL: %s", target)
		}
		seen[target] = true
	}
	for _, target := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64"} {
		if !seen[target] {
			t.Fatalf("missing target %s", target)
		}
	}
}
