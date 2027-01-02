<p align="center">
  <img src="assets/logo.svg" alt="legacyforge logo" width="120" />
</p>

<h1 align="center">legacyforge</h1>

<p align="center"><strong>Point it at the old system nobody dares touch.<br/>
Get an evidence-cited inventory, docs, characterization tests, and a strangler-fig plan — in about a minute, offline.</strong></p>

<p align="center">
  <a href="https://pypi.org/project/legacyforge/"><img alt="PyPI" src="https://img.shields.io/pypi/v/legacyforge" /></a>
  <img alt="Python" src="https://img.shields.io/badge/python-%3E%3D3.10-blue" />
  <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-green" /></a>
  <a href="https://bilal-junaid-jiwani.github.io/legacyforge/docs.html"><img alt="Docs" src="https://img.shields.io/badge/docs-online-amber" /></a>
  <a href="https://bilal-junaid-jiwani.github.io/legacyforge/"><img alt="Website" src="https://img.shields.io/badge/website-legacyforge-amber" /></a>
  <img alt="Dependencies: none" src="https://img.shields.io/badge/dependencies-none-brightgreen" />
  <img alt="CI" src="https://github.com/Bilal-Junaid-Jiwani/legacyforge/actions/workflows/ci.yml/badge.svg" />
</p>

Every claim legacyforge makes cites `file:line` evidence with a confidence level.
What it cannot know goes in `unknowns.md` — no fluent hallucinations about your
production system. And it **never executes the scanned code**: pure static
analysis, local-only, zero dependencies.

**Website:** https://bilal-junaid-jiwani.github.io/legacyforge/ ·
**Docs:** https://bilal-junaid-jiwani.github.io/legacyforge/docs.html ·
**Methodology:** https://bilal-junaid-jiwani.github.io/legacyforge/methodology.html

## 60-second quickstart

```bash
pip install legacyforge          # or: pipx install legacyforge

# Bundled inert legacy demo (PHP + SQL + Python + JS) — works offline:
git clone https://github.com/Bilal-Junaid-Jiwani/legacyforge && cd legacyforge
legacyforge scan examples/legacy-shop
legacyforge docs examples/legacy-shop --out shop-docs --lang ur
legacyforge tests examples/legacy-shop --out shop-tests
legacyforge plan examples/legacy-shop --out shop-plan.md
legacyforge context examples/legacy-shop --out shop-context
```

Then point the same five commands at your real legacy tree.

## Why

You inherited a system with no docs, end-of-life dependencies, and a production
database. Before anyone refactors anything, you need a map you can trust:
what routes exist, what tables they touch, where the secrets and injection
holes are, and what nobody actually knows. legacyforge builds that map from
evidence in the code itself — deterministically, offline, without running a
single line of the scanned system.

## What you get

- **Inventory** — languages + LOC, entry points, routes/APIs (Flask, FastAPI,
  Django, Laravel, Express), Python AST functions/classes, DB schema from SQL DDL
  (tables, columns, FKs), dependencies with end-of-life risk flags
  (PHP < 8, Python 2, old jQuery, …), git archaeology (age, authors, churn hotspots).
- **Security scan** — hardcoded secrets, SQL string concatenation, `eval`/`exec`,
  md5/sha1 passwords, unsanitized `$_GET` echo, `pickle.loads` — each with
  `file:line`, snippet, severity, confidence. Provider credentials are
  detected by shape whatever the variable is called (AWS access key IDs,
  GitHub/Slack/Google/Stripe/AI-provider tokens, JWTs, private-key
  headers). Credential values in snippets are always masked as
  `[REDACTED]` — findings point at the secret so you can rotate it, they
  never republish it (quoted literals in code, unquoted `KEY=value`
  secrets in `.env`/config files, secrets under quoted keys in JSON/dicts/
  PHP arrays, XML element secrets like `<password>…</password>`, and XML
  attribute secrets like `<add key="DbPassword" value="…"/>` (.NET
  appSettings) or `<property name="password" value="…"/>` (Spring) in
  `web.config`, credentials embedded in connection URLs
  (`postgres://app:…@db/prod`, empty-user `redis://:…@cache`),
  literal `Authorization: Bearer/Basic …` headers, and two-argument
  definitions like PHP `define('DB_PASSWORD', '…')` (wp-config.php),
  `environ.setdefault('API_KEY', '…')`, Java
  `System.setProperty("db.password", "…")`, and environment setters like
  Go `os.Setenv("API_KEY", "…")`, .NET
  `Environment.SetEnvironmentVariable("DB_PASSWORD", "…")`, and Python
  `os.putenv("API_KEY", "…")`, and setter/builder calls
  like `dataSource.setPassword("…")`, `builder.withApiKey("…")`, and
  `client.set_api_key("…")` alike).
- **Cited docs** — overview, architecture (Mermaid module graph), API, database
  (Mermaid ERD), business-rule candidates, security, unknowns.
  `--lang ur` adds a Roman Urdu executive summary for owners.
- **Characterization tests** — import-safe golden-master pytest scaffold with
  TODO-marked golden assertions, so refactoring cannot silently change behavior.
- **Modernization plan** — strangler-fig roadmap, executive ROI summary, and
  atomic YAML task specs (one per module/route group, with acceptance criteria
  and rollback).
- **Agent context** — per-module context packs + an `AGENTS.md` export so coding
  agents work from evidence, not vibes.

## CLI

| Command | What it does |
|---|---|
| `legacyforge scan <path> [--json]` | Deterministic inventory + security/EOL findings |
| `legacyforge docs <path> --out DIR [--lang en\|ur]` | Cited markdown documentation |
| `legacyforge tests <path> --out DIR` | Characterization/golden-master test scaffold |
| `legacyforge plan <path> [--out FILE]` | Strangler-fig roadmap + atomic YAML tasks + ROI |
| `legacyforge context <path> --out DIR` | Per-module context packs + `AGENTS.md` |

## Lawful use

Use legacyforge only on code you own or are explicitly authorized to analyze.
It is a static-analysis and documentation tool: it contains no DRM, license, or
access-control circumvention features, and it never executes scanned code.
Security findings are reported so owners can fix them. See the
[methodology page](https://bilal-junaid-jiwani.github.io/legacyforge/methodology.html).

## Development

```bash
PYTHONPATH=src python3 -m unittest discover -s tests
```

Stdlib-only Python >= 3.10. MIT licensed. See [CONTRIBUTING.md](CONTRIBUTING.md),
[SECURITY.md](SECURITY.md), and [CHANGELOG.md](CHANGELOG.md).

---

If legacyforge helped you map a system nobody dared touch, a ⭐ on GitHub helps
the next engineer find it.
