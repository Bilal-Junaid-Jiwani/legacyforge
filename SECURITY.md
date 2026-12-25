# Security Policy

## Reporting
Please report vulnerabilities privately via GitHub Security Advisories on this
repository. Do not open a public issue for an exploitable flaw.

## Design guarantees
- **Static analysis only.** legacyforge never imports or executes scanned code.
  Python is parsed with `ast`; git is queried read-only (`git log`).
- Generated characterization tests are an import-safe scaffold that does not
  import legacy code.
- No network access. Analysis stays on your machine.

## Lawful use
Use legacyforge only on code you own or are authorized to analyze. It provides
no DRM, license, or access-control circumvention features.
