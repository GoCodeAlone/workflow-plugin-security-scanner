//go:build linux

package securityscanner_test

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReleaseArchivePlanCustody(t *testing.T) {
	config, err := os.ReadFile(".github/workflows/release.yml")
	if err != nil {
		t.Fatal(err)
	}
	const marker = "      - name: Verify exact packaged archive custody\n        run: |\n"
	if strings.Count(string(config), marker) != 1 {
		t.Fatal("expected the actual archive custody step")
	}
	_, after, _ := strings.Cut(string(config), marker)
	var body []string
	for _, line := range strings.Split(after, "\n") {
		if !strings.HasPrefix(line, "          ") {
			break
		}
		body = append(body, strings.TrimPrefix(line, "          "))
	}
	run := strings.Join(body, "\n")
	if run == "" || strings.Contains(run, "${{") {
		t.Fatal("missing or unsupported archive shell block")
	}
	for _, tool := range []string{"bash", "git", "jq", "sha256sum", "realpath", "sort", "sed", "awk", "cmp", "timeout"} {
		if _, err := exec.LookPath(tool); err != nil {
			if os.Getenv("GITHUB_ACTIONS") == "true" {
				t.Fatalf("required release fixture tool %s: %v", tool, err)
			}
			t.Skipf("release fixture requires %s", tool)
		}
	}
	const id = "workflow-plugin-security-scanner"
	const tag = "v1.2.3"
	for _, tc := range []string{"exact", "missing-platform", "duplicate-platform", "wrong-source", "wrong-stamp", "wrong-build-id", "noncanonical-binary", "oversized-archive", "missing-archive", "wrong-checksum", "extra-checksum", "wrong-proof", "verifier-refusal", "wrong-verifier"} {
		t.Run(tc, func(t *testing.T) {
			work := t.TempDir()
			env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + work, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1", "GIT_TERMINAL_PROMPT=0"}
			write := func(path, content string, mode os.FileMode) {
				t.Helper()
				p := filepath.Join(work, filepath.FromSlash(path))
				if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(content), mode); err != nil {
					t.Fatal(err)
				}
			}
			git := func(args ...string) string {
				t.Helper()
				cmd := exec.Command("git", args...)
				cmd.Dir, cmd.Env = work, env
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("fixture git %v: %v %s", args, err, out)
				}
				return strings.TrimSpace(string(out))
			}
			manifest := "{\"name\": \"" + id + "\", \"version\": \"0.0.0\", \"downloads\": [{\"url\": \"https://example.invalid/releases/download/v0.0.0/archive\"}]}\n"
			stamp := strings.ReplaceAll(manifest, "0.0.0", "1.2.3")
			// The production stamp operates on an individual version line;
			// keep the real manifest layout in this fixture.
			manifest = strings.ReplaceAll(manifest, ", \"", ",\n  \"")
			stamp = strings.ReplaceAll(stamp, ", \"", ",\n  \"")
			write("plugin.json", manifest, 0o600)
			write("plugin.contracts.json", "{}\n", 0o600)
			write("LICENSE", "fixture license\n", 0o600)
			git("init", "-q")
			git("add", "plugin.json", "plugin.contracts.json", "LICENSE")
			git("-c", "user.name=fixture", "-c", "user.email=fixture@example.invalid", "commit", "-qm", "synthetic fixture")
			commit := git("rev-parse", "HEAD")
			if tc == "wrong-stamp" {
				stamp = strings.ReplaceAll(stamp, "1.2.3", "9.9.9")
			}
			write("plugin.json", stamp, 0o600)
			metadataCommit := commit
			if tc == "wrong-source" {
				metadataCommit = strings.Repeat("0", 40)
			}
			metadata := map[string]any{"project_name": id, "version": "1.2.3", "tag": tag, "commit": metadataCommit, "runtime": map[string]string{"goos": "linux", "goarch": "amd64"}}
			encoded, err := json.Marshal(metadata)
			if err != nil {
				t.Fatal(err)
			}
			write("dist/metadata.json", string(encoded), 0o600)
			var records []map[string]any
			var checksums []string
			for _, platform := range []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64", "windows/amd64", "windows/arm64"} {
				goos, arch, _ := strings.Cut(platform, "/")
				name := id
				if goos == "windows" {
					name += ".exe"
				}
				binary := "dist/" + goos + "-" + arch + "/" + name
				write(binary, platform+" inert binary\n", 0o700)
				record := map[string]any{"type": "Binary", "internal_type": 4, "goos": goos, "goarch": arch, "name": name, "path": binary, "extra": map[string]string{"ID": "default"}}
				alter := platform == "linux/amd64"
				if alter && tc == "wrong-build-id" {
					record["extra"] = map[string]string{"ID": "other"}
				}
				if alter && tc == "noncanonical-binary" {
					record["path"] = "dist/../" + binary
				}
				if !(alter && tc == "missing-platform") {
					records = append(records, record)
				}
				if alter && tc == "duplicate-platform" {
					records = append(records, record)
				}
				// This fixture proves the owner plan/delegation contract only. The
				// released shared verifier checks real archive bytes in snapshot CI.
				archive := id + "-" + goos + "-" + arch + ".tar.gz"
				payload := platform + " inert archive bytes\n"
				if !(alter && tc == "missing-archive") {
					write("dist/"+archive, payload, 0o600)
				}
				digest := fmt.Sprintf("%x", sha256.Sum256([]byte(payload)))
				if alter && tc == "wrong-checksum" {
					digest = strings.Repeat("f", 64)
				}
				checksums = append(checksums, digest+"  "+archive)
				if tc == "oversized-archive" && platform == "darwin/amd64" {
					if err := os.Truncate(filepath.Join(work, "dist", archive), 1073741825); err != nil {
						t.Fatal(err)
					}
				}
			}
			encoded, err = json.Marshal(records)
			if err != nil {
				t.Fatal(err)
			}
			write("dist/artifacts.json", string(encoded), 0o600)
			if tc == "extra-checksum" {
				checksums = append(checksums, strings.Repeat("0", 64)+"  unexpected.tar.gz")
			}
			write("dist/checksums.txt", strings.Join(checksums, "\n")+"\n", 0o600)
			const pinned = "a0cb54574ef42b6beed88f2b70fb9cb01bd29f8579b0bb6e44b49d626051b8a4"
			if strings.Count(run, pinned) != 1 {
				t.Fatal("archive verifier must recheck exact production digest")
			}
			// Substitute only the exact digest for a test-only receipt process;
			// no archive parser or verifier implementation is emulated here.
			verifier := "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"$TEST_RECEIPT\"\n"
			if tc == "verifier-refusal" {
				verifier += "exit 42\n"
			} else if tc == "wrong-proof" {
				verifier += "printf '%s\\n' '{\"schema\":\"workflow.release-archive-proof.v1\",\"archives\":5,\"members\":24,\"metadata\":2}'\n"
			} else {
				verifier += "printf '%s\\n' '{\"schema\":\"workflow.release-archive-proof.v1\",\"archives\":6,\"members\":24,\"metadata\":2}'\n"
			}
			fixtureRun := strings.Replace(run, pinned, fmt.Sprintf("%x", sha256.Sum256([]byte(verifier))), 1)
			if tc == "wrong-verifier" {
				verifier += "# changed bytes\n"
			}
			write("wfctl-bin/wfctl", verifier, 0o700)
			receipt := filepath.Join(work, "receipt")
			cmd := exec.Command("bash", "-c", fixtureRun)
			cmd.Dir = work
			cmd.Env = append(env, "GITHUB_REF_NAME="+tag, "GITHUB_SHA="+commit, "RUNNER_TEMP="+work, "TEST_RECEIPT="+receipt)
			out, err := cmd.CombinedOutput()
			got, receiptErr := os.ReadFile(receipt)
			switch tc {
			case "exact", "wrong-proof", "verifier-refusal":
				if receiptErr != nil || string(got) != "plugin verify-release-archives --plan dist/release-custody/plan.json .\n" {
					t.Fatalf("exact shared verifier delegation missing: %v %q", receiptErr, got)
				}
				if (tc == "exact") != (err == nil) {
					t.Fatalf("unexpected owner plan result: %v %s", err, out)
				}
			default:
				if err == nil || !os.IsNotExist(receiptErr) {
					t.Fatalf("invalid owner plan reached verifier: %v %v %s", err, receiptErr, out)
				}
				if tc == "oversized-archive" && !strings.Contains(string(out), "release archive size out of bounds") {
					t.Fatalf("oversized input was not refused before verification: %s", out)
				}
			}
			if tc != "exact" {
				return
			}
			// Assert exact expected source/build identities and all six targets.
			var plan struct {
				Schema   string `json:"schema"`
				Archives []struct {
					Target, Path, SHA256 string
					Bytes                int64
					Members              []struct {
						Name, Path, Role string
						Mode             int
					}
				}
				Metadata []struct {
					Path, SHA256 string
					Bytes        int64
				}
			}
			raw, err := os.ReadFile(filepath.Join(work, "dist/release-custody/plan.json"))
			if err != nil || json.Unmarshal(raw, &plan) != nil || plan.Schema != "workflow.release-archive-plan.v1" || len(plan.Archives) != 6 || len(plan.Metadata) != 2 {
				t.Fatalf("invalid owner plan: %v %s", err, raw)
			}
			seen := map[string]bool{}
			for _, archive := range plan.Archives {
				if seen[archive.Target] || len(archive.Members) != 4 {
					t.Fatalf("duplicate or incomplete archive target: %+v", archive)
				}
				seen[archive.Target] = true
				if archive.Path != "dist/"+id+"-"+archive.Target+".tar.gz" {
					t.Fatalf("wrong archive path: %+v", archive)
				}
				bytes, err := os.ReadFile(filepath.Join(work, archive.Path))
				if err != nil || archive.Bytes != int64(len(bytes)) || archive.SHA256 != fmt.Sprintf("sha256:%x", sha256.Sum256(bytes)) {
					t.Fatalf("wrong archive identity: %+v %v", archive, err)
				}
				name := id
				if strings.HasPrefix(archive.Target, "windows-") {
					name += ".exe"
				}
				for i, source := range []string{"plugin.json", "plugin.contracts.json", "LICENSE"} {
					m := archive.Members[i]
					if m.Name != source || m.Path != source || m.Role != "source" || m.Mode != 420 {
						t.Fatalf("wrong source declaration: %+v", m)
					}
				}
				m := archive.Members[3]
				if m.Name != name || m.Path != "dist/"+archive.Target+"/"+name || m.Role != "binary" || m.Mode != 493 {
					t.Fatalf("wrong binary declaration: %+v", m)
				}
			}
			for _, target := range []string{"darwin-amd64", "darwin-arm64", "linux-amd64", "linux-arm64", "windows-amd64", "windows-arm64"} {
				if !seen[target] {
					t.Fatalf("missing target %s", target)
				}
			}
			for i, path := range []string{"dist/metadata.json", "dist/artifacts.json"} {
				m := plan.Metadata[i]
				bytes, err := os.ReadFile(filepath.Join(work, path))
				if err != nil || m.Path != path || m.Bytes != int64(len(bytes)) || m.SHA256 != fmt.Sprintf("sha256:%x", sha256.Sum256(bytes)) {
					t.Fatalf("wrong metadata declaration: %+v %v", m, err)
				}
			}
		})
	}
}
