# Changelog

## [0.1.2] - 2026-12-26
- Security fix: provider credentials are now detected by shape, whatever
  the variable is called — AWS access key IDs, GitHub tokens (classic and
  fine-grained), Slack tokens, Google API keys, Stripe live keys,
  `sk-ant-`/`sk-proj-` AI provider keys, JWTs, and private-key headers.
  Previously `aws = "AKIA…"` or `x == "ghp_…"` matched no key-name pattern,
  so the token was neither flagged nor redacted and could be republished
  verbatim in a business-rule snippet, generated docs, or context pack.
  Provider shapes are now masked as `[REDACTED]` in every snippet (key
  material glued after a private-key header included; the header itself
  stays as evidence), and documented placeholders such as the AWS example
  key are not flagged.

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
