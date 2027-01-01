package internal

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// trivyBackend runs trivy CLI for container and dependency scanning.
type trivyBackend struct{}

// trivyReport is the top-level structure of trivy's JSON output.
type trivyReport struct {
	SchemaVersion int           `json:"SchemaVersion"`
	ArtifactName  string        `json:"ArtifactName"`
	ArtifactType  string        `json:"ArtifactType"`
	Results       []trivyResult `json:"Results"`
}

type trivyResult struct {
	Target          string          `json:"Target"`
	Class           string          `json:"Class"`
	Vulnerabilities json.RawMessage `json:"Vulnerabilities"`
}

type trivyVulnEntry struct {
	VulnerabilityID  string `json:"VulnerabilityID"`
	PkgName          string `json:"PkgName"`
	InstalledVersion string `json:"InstalledVersion"`
	FixedVersion     string `json:"FixedVersion"`
	Title            string `json:"Title"`
	Severity         string `json:"Severity"`
}

func (b *trivyBackend) ScanSAST(_ context.Context, _ SASTOpts) (*ScanOutput, error) {
	return nil, fmt.Errorf("trivy backend does not support SAST scanning; use semgrep")
}

func (b *trivyBackend) ScanContainer(ctx context.Context, opts ContainerOpts) (*ScanOutput, error) {
	if err := validateSeverityThreshold(opts.SeverityThreshold); err != nil {
		return nil, err
	}
	if opts.TargetImage == "" {
		return nil, fmt.Errorf("trivy: target image is required")
	}
	args := []string{"image", "--format", "json", "--quiet", "--scanners", "vuln", "--exit-code", "0"}
	if opts.IgnoreUnfixed {
		args = append(args, "--ignore-unfixed")
	}
	args = append(args, "--", opts.TargetImage)
	out, err := runScannerCommand(ctx, "trivy", args...)
	if err != nil {
		return nil, err
	}
	return b.parseReport(out, "container_image", opts.SeverityThreshold)
}

func (b *trivyBackend) ScanDeps(ctx context.Context, opts DepsOpts) (*ScanOutput, error) {
	if err := validateSeverityThreshold(opts.FailOnSeverity); err != nil {
		return nil, err
	}
	if opts.SourcePath == "" {
		return nil, fmt.Errorf("trivy: source path is required")
	}
	// Preserve every severity; the common gate evaluates the full report.
	args := []string{"fs", "--format", "json", "--quiet", "--scanners", "vuln", "--exit-code", "0", "--", opts.SourcePath}
	out, err := runScannerCommand(ctx, "trivy", args...)
	if err != nil {
		return nil, err
	}
	return b.parseReport(out, "filesystem", opts.FailOnSeverity)
}

func (b *trivyBackend) parseReport(data []byte, artifactType, threshold string) (*ScanOutput, error) {
	var report trivyReport
	if err := json.Unmarshal(data, &report); err != nil {
		return nil, fmt.Errorf("trivy: parse output: %w", err)
	}

	// Trivy legitimately omits Vulnerabilities for a scanned target with no
	// findings. An absent target census is not evidence of a completed scan.
	if report.SchemaVersion != 2 || report.ArtifactName == "" || report.ArtifactType != artifactType || len(report.Results) == 0 {
		return nil, fmt.Errorf("trivy: incomplete scan report or no scanned targets")
	}
	output := &ScanOutput{
		Scanner:  "trivy",
		Findings: []FindingOutput{},
	}
	for _, result := range report.Results {
		if result.Target == "" || (result.Class != "os-pkgs" && result.Class != "lang-pkgs") {
			return nil, fmt.Errorf("trivy: invalid vulnerability target identity or class")
		}
		var vulnerabilities []trivyVulnEntry
		if result.Vulnerabilities != nil {
			if err := json.Unmarshal(result.Vulnerabilities, &vulnerabilities); err != nil || vulnerabilities == nil {
				return nil, fmt.Errorf("trivy: invalid vulnerabilities array")
			}
		}
		for _, v := range vulnerabilities {
			severity := strings.ToLower(v.Severity)
			if severityRank(severity) == 0 || v.VulnerabilityID == "" || v.PkgName == "" || v.InstalledVersion == "" {
				return nil, fmt.Errorf("trivy: invalid finding identity or severity")
			}
			output.Findings = append(output.Findings, FindingOutput{
				RuleID:   v.VulnerabilityID,
				Severity: severity,
				Message:  v.Title,
				Location: fmt.Sprintf("%s@%s", v.PkgName, v.InstalledVersion),
			})
			computeSummary(&output.Summary, severity)
		}
	}
	output.PassedGate = severityGatePasses(output.Findings, threshold)
	return output, nil
}
