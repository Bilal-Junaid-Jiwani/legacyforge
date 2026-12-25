# Changelog

## [0.1.1] - 2026-12-25
- Security fix: credential values are now masked as `[REDACTED]` in every
  snippet — scan JSON, generated docs (`security.md`, `business-rules.md`)
  and context packs previously republished the literal hardcoded secret
  they flagged. Redaction covers quoted literals, `key == "literal"`
  comparisons, `Authorization: Bearer …` tokens and `scheme://user:pass@`
  URLs, and is re-applied when generators emit snippets.
- Unquoted secrets in config files (`.env`, INI, YAML, `.properties`, …)
  are now detected as `hardcoded-secret` findings; unquoted assignments in
  code (`password = user_input`) are still not flagged.
- Scan output `version` now reports the package version instead of a
  hardcoded `0.1.0` literal.

## 0.1.0 — 2026-12-25
- `scan`: deterministic inventory (languages/LOC, entry points, Flask/FastAPI/Django/Laravel/Express routes, Python AST symbols, SQL DDL schema with FKs, dependencies + EOL flags, git archaeology, security findings) — every finding with `file:line` evidence and confidence.
- `docs`: cited markdown (overview, architecture + Mermaid module graph, API, database + ERD, business-rule candidates, security, unknowns); `--lang ur` Roman Urdu executive summary.
- `tests`: import-safe characterization/golden-master pytest scaffold with TODO golden assertions.
- `plan`: strangler-fig roadmap, executive ROI summary, atomic YAML task specs.
- `context`: per-module context packs + `AGENTS.md` export for coding agents.
- Bundled inert `examples/legacy-shop` demo (PHP + SQL + Python + JS).
- Static analysis only: scanned code is never executed.
