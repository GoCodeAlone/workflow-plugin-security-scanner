package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// grypeBackend runs grype CLI for dependency vulnerability scanning.
type grypeBackend struct{}

// grypeReport is the top-level structure of grype's JSON output.
type grypeReport struct {
	Matches    []grypeMatch `json:"matches"`
	Source     *grypeSource `json:"source"`
	Descriptor *struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"descriptor"`
}

type grypeSource struct {
	Type   string          `json:"type"`
	Target json.RawMessage `json:"target"`
}

// Grype v0.124's source model uses strings for directory/file/SBOM/PURL/CPE,
// Zarf and snap sources, and Syft ImageMetadata for image/OCI model sources.
// Validate the emitted kind and shape; this is not target path equivalence.
func validGrypeSource(source *grypeSource) bool {
	if source == nil {
		return false
	}
	switch source.Type {
	case "directory", "file", "sbom-file", "purl", "cpe", "zarf-package", "snap":
		var target string
		if err := json.Unmarshal(source.Target, &target); err != nil {
			return false
		}
		return strings.TrimSpace(target) != ""
	case "image", "oci-model":
		var target struct {
			ImageID        string `json:"imageID"`
			ManifestDigest string `json:"manifestDigest"`
		}
		if err := json.Unmarshal(source.Target, &target); err != nil {
			return false
		}
		return strings.TrimSpace(target.ImageID) != "" || strings.TrimSpace(target.ManifestDigest) != ""
	default:
		return false
	}
}

type grypeMatch struct {
	Vulnerability grypeVuln `json:"vulnerability"`
	Artifact      struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"artifact"`
}

type grypeVuln struct {
	ID          string `json:"id"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	Fix         struct {
		Versions []string `json:"versions"`
	} `json:"fix"`
}

func (b *grypeBackend) ScanSAST(_ context.Context, _ SASTOpts) (*ScanOutput, error) {
	return nil, fmt.Errorf("grype backend does not support SAST scanning; use semgrep")
}

func (b *grypeBackend) ScanContainer(_ context.Context, _ ContainerOpts) (*ScanOutput, error) {
	return nil, fmt.Errorf("grype backend does not support container scanning via this method; use trivy")
}

func (b *grypeBackend) ScanDeps(ctx context.Context, opts DepsOpts) (*ScanOutput, error) {
	if err := validateSeverityThreshold(opts.FailOnSeverity); err != nil {
		return nil, err
	}
	if opts.SourcePath == "" {
		return nil, fmt.Errorf("grype: source path is required")
	}
	args := []string{"-o", "json", "--quiet", "--", opts.SourcePath}

	out, err := runScannerCommand(ctx, "grype", args...)
	if err != nil {
		return nil, err
	}

	var report grypeReport
	if jsonErr := json.Unmarshal(out, &report); jsonErr != nil {
		return nil, fmt.Errorf("grype: parse output: %w", jsonErr)
	}

	if report.Matches == nil || !validGrypeSource(report.Source) ||
		report.Descriptor == nil || report.Descriptor.Name != "grype" || report.Descriptor.Version == "" {
		return nil, fmt.Errorf("grype: incomplete scan report")
	}
	output := &ScanOutput{
		Scanner:  "grype",
		Findings: make([]FindingOutput, 0, len(report.Matches)),
	}
	for _, m := range report.Matches {
		severity := strings.ToLower(m.Vulnerability.Severity)
		if severity == "negligible" {
			severity = "info"
		}
		if severityRank(severity) == 0 || m.Vulnerability.ID == "" || m.Artifact.Name == "" || m.Artifact.Version == "" {
			return nil, fmt.Errorf("grype: invalid finding identity or severity")
		}
		fixVersion := ""
		if len(m.Vulnerability.Fix.Versions) > 0 {
			fixVersion = m.Vulnerability.Fix.Versions[0]
		}
		output.Findings = append(output.Findings, FindingOutput{
			RuleID:   m.Vulnerability.ID,
			Severity: severity,
			Message:  m.Vulnerability.Description,
			Location: fmt.Sprintf("%s@%s (fix: %s)", m.Artifact.Name, m.Artifact.Version, fixVersion),
		})
		computeSummary(&output.Summary, severity)
	}
	output.PassedGate = severityGatePasses(output.Findings, opts.FailOnSeverity)
	return output, nil
}
