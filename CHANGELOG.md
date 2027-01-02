# Changelog

## [0.1.8] - 2027-01-02
- Security fix: secrets planted through environment-setter calls are now
  detected and redacted — Go `os.Setenv("API_KEY", "…")`, C
  `setenv("DB_PASSWORD", "…", 1)`, .NET
  `Environment.SetEnvironmentVariable("DB_PASSWORD", "…")`, Python
  `os.putenv("API_KEY", "…")`, and PHP `apache_setenv('CLIENT_SECRET', '…')`.
  These are the calls legacy bootstraps use to plant a credential before
  the app starts; the name and value are separate string arguments with a
  comma between them, so no `=`/`:`/`=>` operator existed for the key-name
  patterns to anchor on: previously none of these were flagged and the
  value was not masked, so it could leak verbatim into a business-rule
  snippet, generated docs, or context pack. Non-secret names
  (`os.Setenv("DB_HOST", "db.internal")`), `PASSWORD_HINT`-style names,
  variable/`getenv(...)` values, env references (`"${DB_PASSWORD}"`), and
  placeholders are not flagged, and env references stay readable in
  snippets.

## [0.1.7] - 2027-01-01
- Security fix: secrets passed to setter/builder methods are now detected
  and redacted — Java/Spring `dataSource.setPassword("…")`, fluent
  `builder.withApiKey("…")` / `WithPassword("…")`, Python
  `client.set_api_key("…")`, and PHP `$client->setClientSecret('…')`
  (also `setDbPassword`, `setAccessToken`, `withRefreshToken`,
  `setSecretKey`). The secret name is the tail of the method name and the
  value is its sole literal argument, so no `=`/`:`/`=>` operator existed
  for the key-name patterns to anchor on: previously none of these were
  flagged and the value was not masked, so it could leak verbatim into a
  business-rule snippet, generated docs, or context pack.
  `setUsername(...)`, `setPasswordHint(...)`, `setPasswordEncoder(...)`,
  variable/`getenv(...)` values, env references (`"${DB_PASSWORD}"`), and
  placeholders are not flagged, and env references stay readable in
  snippets.

## [0.1.6] - 2026-12-30
- Security fix: secrets in two-argument name/value definitions are now
  detected and redacted — PHP `define('DB_PASSWORD', '…')` (the
  wp-config.php shape, including `AUTH_KEY` and `SECURE_AUTH_SALT`),
  Python `os.environ.setdefault('API_KEY', '…')`, and Java
  `System.setProperty("db.password", "…")`. The name and value are
  separate string arguments with a comma between them, so no `=`/`:`/`=>`
  operator existed for the key-name patterns to anchor on: previously
  none of these were flagged and the value was not masked, so it could
  leak verbatim into a business-rule snippet, generated docs, or context
  pack. Non-secret constants (`define('DB_HOST', 'localhost')`),
  `password_hint`-style names, variable/`getenv(...)` values, and
  placeholders are not flagged.

## [0.1.5] - 2026-12-29
- Security fix: credentials embedded in connection URLs and literal
  `Authorization` headers are now detected and redacted — the classic
  legacy config shapes where no variable is named like a secret:
  `DATABASE_URL = "postgres://app:…@db/prod"`, `amqp://guest:…@mq/vh`,
  the empty-user `redis://:…@cache` form, commented-out connection
  strings, and `"Authorization": "Bearer …"` / `"Basic …"` headers
  (including `curl -H "Authorization: …"`). Previously none of these
  were flagged, and the empty-user redis password and Basic blobs were
  not even masked, so they could leak verbatim into a business-rule
  snippet, generated docs, or context pack; the host stays as evidence,
  only the credential is masked. Env/property references
  (`postgres://app:${DB_PASSWORD}@db`), masks (`redis://:********@cache`),
  placeholders, plain `host:port` URLs, and variable-built headers
  (`"Bearer " + token`) are not flagged, and env references stay
  readable in snippets.

## [0.1.4] - 2026-12-28
- Security fix: XML *attribute* secrets are now detected and redacted —
  the classic legacy config shape where the secret name and value live in
  different attributes of one tag: .NET appSettings
  (`<add key="DbPassword" value="…"/>`), Spring
  (`<property name="password" value="…"/>`), either attribute order,
  single or double quotes, and the nested form
  (`<property name="apiKey"><value>…</value></property>`,
  `<setting name="Password"><value>…</value></setting>`). Previously
  `value=` carried no secret name, so no pattern matched and the value
  was neither flagged nor masked. Non-secret keys, `password_hint`-style
  keys, placeholders, masked values (`********`), and env/property
  references (`${DB_PASSWORD}`, `#{db.password}`) are not flagged, and
  env references stay readable in snippets.

## [0.1.3] - 2026-12-27
- Security fix: secrets under a *quoted* key are now detected and redacted —
  JSON config (`"db_password": "…"`), Python/PHP dicts and arrays
  (`{'api_key': '…'}`, `'password' => '…'`), and subscript assignment
  (`cfg["api_key"] = "…"`). Previously the quote between key and colon
  matched no pattern, so the value was neither flagged nor masked and could
  leak verbatim into a business-rule snippet, generated docs, or context
  pack. XML element secrets (`<password>…</password>` in `web.config` and
  similar legacy config) are likewise flagged and masked, and `.config`
  files now count as config for unquoted secrets, so connection strings
  (`Password=…;`) are caught too. Placeholders, `password_hint`-style keys,
  and variable dict values (`{'password': user_input}`) are not flagged.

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
