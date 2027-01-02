# workflow-plugin-security-scanner

> ⚠️ **Experimental** — This plugin compiles and passes its unit tests but has not been validated in any active GoCodeAlone-internal production deployment. Use with caution. Please [open an issue](https://github.com/GoCodeAlone/workflow-plugin-security-scanner/issues/new) if you adopt it so we can promote it to **verified** status.

## Engine compatibility

Requires Workflow v0.83.0 or later. The external scanner module needs the engine's removal of its built-in scanner registration in v0.83.0; earlier transport compatibility alone does not guarantee ordinary engine registration.

## Scanner execution

Provision the chosen upstream command on the plugin process's PATH. This
plugin calls the real Semgrep (SAST), Trivy (container or filesystem dependency
vulnerabilities), or Grype (dependencies) CLI; it does not bundle a scanner or
vulnerability database. Configure a step's `scanner` explicitly. The
`security.scanner` service defaults to Semgrep, Trivy, and Grype respectively
unless a compatible backend is configured. Production does not accept a `mock`
backend or non-default deprecated mock configuration; fake scanner responses
are confined to test-only command fixtures. Install the actual selected scanner.

For example, a dependency step can use:

```yaml
- name: dependency-scan
  type: step.deps_scan
  config:
    scanner: grype
    source_path: .
    fail_on_severity: high
```

A supported nonempty severity threshold compares all normalized findings.
An omitted threshold is report-only, not a policy check. A nonzero scanner
exit, an incomplete scan report, unknown severity, or missing scan coverage
returns an error, not an empty clean result. Consume `passed_gate` explicitly
in the calling pipeline's failure policy; the step returns a typed result and
does not silently turn a reported finding into automatic pipeline termination.
Keep existing independent security checks active. Real Semgrep and Grype
qualification uses bounded harmless public fixtures; Trivy runtime coverage
is separate and is not implied by those results.

### Migrating from v1 to v2

- Remove `mock` backend selections and deprecated `mock_findings` or
  `mock_passed` configuration. Install the actual supported scanner CLI and
  provide its required rules or vulnerability database.
- Declare each step's `scanner` in its own configuration. Runtime pipeline
  state does not override the configured backend.
- Treat scanner execution errors as failures, not clean reports. A valid
  report's `passed_gate` remains an explicit policy signal; configure the
  caller to fail when required, and set a severity threshold if gating.
- Workflow v0.83.0 remains the minimum supported ordinary engine host.

The checked-in release manifest uses the canonical binary plugin version;
local unstamped Go builds retain the development version sentinel `0.0.0`.
GoReleaser stamps both the runtime binary and packaged manifest for releases.
