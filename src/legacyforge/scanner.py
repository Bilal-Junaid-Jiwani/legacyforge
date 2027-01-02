"""Deterministic, static-only inventory of a legacy codebase.

HARD RULE: this module never imports or executes scanned code. Python files
are parsed with ``ast`` (parse only), everything else is regex/text analysis,
and git is queried read-only (``git log``).
"""
from __future__ import annotations

import ast
import json
import os
import re
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from . import __version__

SKIP_DIRS = {".git", "__pycache__", "node_modules", "vendor", ".venv", "venv",
             "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", "target"}
MAX_FILE_BYTES = 2_000_000

LANGUAGES = {
    ".py": "Python", ".php": "PHP", ".js": "JavaScript", ".mjs": "JavaScript",
    ".cjs": "JavaScript", ".ts": "TypeScript", ".tsx": "TypeScript",
    ".jsx": "JavaScript", ".sql": "SQL", ".html": "HTML", ".htm": "HTML",
    ".css": "CSS", ".java": "Java", ".rb": "Ruby", ".go": "Go",
    ".cs": "C#", ".vb": "Visual Basic", ".c": "C", ".h": "C",
    ".cpp": "C++", ".cc": "C++", ".sh": "Shell", ".pl": "Perl",
    ".cob": "COBOL", ".cbl": "COBOL", ".asp": "Classic ASP",
    ".aspx": "ASP.NET", ".jsp": "JSP", ".json": "JSON", ".xml": "XML",
    ".yml": "YAML", ".yaml": "YAML", ".md": "Markdown", ".txt": "Text",
    ".ini": "INI", ".cfg": "INI", ".env": "Env", ".lock": "Lockfile",
}
CODE_EXTS = {".py", ".php", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx",
             ".sql", ".java", ".rb", ".go", ".cs", ".vb", ".c", ".h",
             ".cpp", ".cc", ".sh", ".pl", ".cob", ".cbl", ".asp", ".aspx", ".jsp"}

ENTRY_NAMES = {"main.py", "app.py", "index.php", "manage.py", "server.js",
               "index.js", "main.js", "wsgi.py", "asgi.py", "run.py",
               "artisan", "index.html", "Program.cs", "main.go", "app.rb"}

# name -> (max EOL version exclusive, note). Static, conservative, dated 2026.
KNOWN_EOL = {
    "php": ((8, 0), "PHP < 8.0 is end-of-life (security support ended)"),
    "python": ((3, 9), "Python < 3.9 is end-of-life; Python 2 long EOL"),
    "python2": ((99,), "Python 2 is end-of-life since 2020"),
    "jquery": ((3, 5), "jQuery < 3.5 has known XSS CVEs; 1.x/2.x long EOL"),
    "django": ((4, 2), "Django < 4.2 LTS is end-of-life"),
    "flask": ((2, 0), "Flask < 2.0 is unsupported"),
    "laravel/framework": ((10, 0), "Laravel < 10 is end-of-life"),
    "express": ((4, 17), "Express < 4.17 is old; check for known CVEs"),
    "angular": ((17, 0), "Angular < 17 is out of support"),
    "bootstrap": ((4, 0), "Bootstrap < 4 is end-of-life"),
    "mysql": ((8, 0), "MySQL < 8.0 is end-of-life"),
    "requests": ((2, 31), "requests < 2.31 has known CVEs"),
    "pillow": ((10, 0), "Pillow < 10 has known CVEs"),
    "werkzeug": ((2, 0), "Werkzeug < 2.0 is unsupported"),
    "sqlalchemy": ((1, 4), "SQLAlchemy < 1.4 is legacy"),
    "node": ((18, 0), "Node < 18 is end-of-life"),
    "ruby": ((3, 1), "Ruby < 3.1 is end-of-life"),
    "guzzlehttp/guzzle": ((7, 0), "Guzzle < 7 is unsupported"),
}

ROUTE_PATTERNS = [
    # Flask / FastAPI decorators
    (re.compile(r"@\w+\.(route)\(\s*['\"]([^'\"]+)['\"](?:[^)]*methods\s*=\s*\[([^\]]*)\])?"),
     "flask"),
    (re.compile(r"@\w+\.(get|post|put|delete|patch|head|options)\(\s*['\"]([^'\"]+)['\"]"),
     "fastapi/flask"),
    # Django
    (re.compile(r"\b(path|re_path|url)\(\s*r?['\"]([^'\"]*)['\"]"), "django"),
    # Laravel
    (re.compile(r"Route::(get|post|put|delete|patch|any|resource)\(\s*['\"]([^'\"]+)['\"]"),
     "laravel"),
    # Express
    (re.compile(r"\b(?:app|router|server)\.(get|post|put|delete|patch|all|use)\(\s*['\"]([^'\"]+)['\"]"),
     "express"),
]

# Provider credential formats are recognizable by shape alone, whatever the
# variable is called (`aws = "AKIA..."`, `x == "ghp_..."`). The generic
# key-name pattern below misses those, and unredacted they leaked into
# business-rule snippets. Checked first so one line yields one finding.
_PROVIDER_SECRETS = [
    ("AWS access key ID", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{22,255})"
        r"(?![0-9A-Za-z_-])")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}(?![0-9A-Za-z_-])")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])")),
    ("Stripe live key", re.compile(r"\b[rs]k_live_[0-9A-Za-z]{16,}\b")),
    ("AI provider API key", re.compile(
        r"\bsk-(?:ant|proj)-[A-Za-z0-9_-]{20,}(?![0-9A-Za-z_-])")),
    ("JWT", re.compile(
        r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
        r"(?![0-9A-Za-z_-])")),
    ("private key", re.compile(
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----")),
]

# XML attribute secrets — the classic legacy config shape where the secret
# name and the secret value live in *different* attributes of one tag:
# .NET appSettings (`<add key="DbPassword" value="..." />`), Spring
# (`<property name="password" value="..."/>`), in either attribute order,
# plus the nested form (`<property name="apiKey"><value>...</value>`).
# The bare/quoted-key patterns miss these because `value=` itself carries
# no secret name, so the value was neither flagged nor masked.
_SECRET_NAME = (r"[\w.-]*(?:password|passwd|pwd|secret|api[_-]?key|"
                r"access[_-]?token|auth[_-]?token|private[_-]?key)\b")
_XML_ATTR_SECRET_PATTERNS = []
_XML_ATTR_REDACT_PATTERNS = []
for _q in ('"', "'"):
    _XML_ATTR_SECRET_PATTERNS += [
        re.compile(rf"(?i)<[^>]*\b(?:key|name)\s*=\s*{_q}{_SECRET_NAME}{_q}"
                   rf"[^>]*\bvalue\s*=\s*{_q}(?P<quoted>[^{_q}]{{4,}}){_q}"),
        re.compile(rf"(?i)<[^>]*\bvalue\s*=\s*{_q}(?P<quoted>[^{_q}]{{4,}}){_q}"
                   rf"[^>]*\b(?:key|name)\s*=\s*{_q}{_SECRET_NAME}{_q}"),
    ]
    # env/property references (${DB_PASSWORD}, #{...}, $(...)) are not
    # literal secrets — keep them readable, matching detection placeholders
    _XML_ATTR_REDACT_PATTERNS += [
        (re.compile(rf"(?i)(<[^>]*\b(?:key|name)\s*=\s*{_q}{_SECRET_NAME}{_q}"
                    rf"[^>]*\bvalue\s*=\s*{_q})(?!\$\{{|\#\{{|\$\()[^{_q}]*({_q})"),
         r"\1[REDACTED]\2"),
        (re.compile(rf"(?i)(<[^>]*\bvalue\s*=\s*{_q})(?!\$\{{|\#\{{|\$\()[^{_q}]*"
                    rf"({_q}[^>]*\b(?:key|name)\s*=\s*{_q}{_SECRET_NAME}{_q})"),
         r"\1[REDACTED]\2"),
    ]
_XML_ATTR_SECRET_PATTERNS.append(re.compile(
    rf"(?i)<(?:property|setting)\b[^>]*\bname\s*=\s*(['\"]){_SECRET_NAME}\1"
    rf"[^>]*>\s*<value>\s*(?P<quoted>[^<\s][^<]{{3,}}?)\s*</value>"))
_XML_ATTR_REDACT_PATTERNS.append((
    re.compile(rf"(?i)(<(?:property|setting)\b[^>]*\bname\s*=\s*(['\"])"
               rf"{_SECRET_NAME}\2[^>]*>\s*<value>)(?!\$\{{|\#\{{|\$\()[^<]*"
               rf"(</value>)"),
    r"\1[REDACTED]\3"))

# Credentials embedded in a connection URL or an Authorization header —
# the classic legacy config shapes where no variable is named like a secret
# (`DATABASE_URL = "postgres://app:...@db/prod"`, `redis://:...@cache`
# with its empty user, `"Authorization": "Basic ..."`). The key-name
# patterns below miss these, and the empty-user redis form and Basic
# blobs were not even masked, so they leaked verbatim into snippets.
_EMBEDDED_CREDENTIALS = [
    ("URL-embedded credential", re.compile(
        r"(?i)\b[a-z][a-z0-9+.\-]*://[^\s/@:'\"]*:"
        r"(?P<quoted>[^\s/@'\"]{4,})@")),
    ("Authorization header credential", re.compile(
        r"(?i)\bauthorization\b['\"]?\s*\]?\s*[:=]\s*['\"]?\s*"
        r"(?:bearer|basic)\s+(?P<quoted>[A-Za-z0-9._~+/=-]{8,})")),
]

# Two-argument name/value definitions — the secret name and value are
# separate string arguments with a comma between them, so no `=`/`:`/`=>`
# operator exists for the key-name patterns to anchor on: PHP
# `define('DB_PASSWORD', '...')` (the wp-config.php shape, including
# `AUTH_KEY` / `SECURE_AUTH_SALT`), Python
# `os.environ.setdefault('API_KEY', '...')`, Java
# `System.setProperty("db.password", "...")`, and the environment
# setters legacy bootstraps use to plant a credential before the app
# starts — Go `os.Setenv("API_KEY", "...")`, C `setenv("API_KEY", "...", 1)`,
# .NET `Environment.SetEnvironmentVariable("DB_PASSWORD", "...")`,
# Python `os.putenv("API_KEY", "...")`, PHP `apache_setenv('API_KEY', '...')`.
# Previously none of these were flagged and the value was not masked
# either, so it could leak verbatim into a snippet, generated docs, or
# context pack.
_TWO_ARG_SECRET_NAME = (
    r"[\w.-]*(?:password|passwd|pwd|secret[_-]?key|secret|api[_-]?key|"
    r"auth[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key|salt)\b")
_TWO_ARG_FUNCS = (r"(?:define|setdefault|setProperty|"
                  r"SetEnvironmentVariable|apache_setenv|setenv|putenv)")
_TWO_ARG_SECRET = re.compile(
    rf"(?i)\b{_TWO_ARG_FUNCS}\s*\(\s*"
    rf"(['\"]){_TWO_ARG_SECRET_NAME}\1\s*,\s*"
    rf"(['\"])(?P<quoted>[^'\"]{{4,}})\2")

# Setter / builder method calls — the secret name is the tail of the
# method name and the value is its sole literal argument, so no
# `=`/`:`/`=>` operator exists for the key-name patterns to anchor on:
# Java/Spring `dataSource.setPassword("...")`, fluent
# `builder.withApiKey("...")` / `WithPassword("...")`, Python
# `client.set_api_key("...")`, PHP `$client->setClientSecret('...')`.
# Previously none of these were flagged and the value was not masked
# either, so it could leak verbatim into a snippet, generated docs, or
# context pack. The trailing ``\b`` keeps `setPasswordHint(...)`,
# `setPasswordEncoder(...)` and `setApiKeyId(...)` out.
_SETTER_SECRET_NAME = (
    r"(?:secret[_-]?key|password|passwd|pwd|secret|api[_-]?key|"
    r"auth[_-]?key|(?:access|auth|refresh|bearer)[_-]?token|"
    r"private[_-]?key)\b")
_SETTER_SECRET = re.compile(
    rf"(?i)\b(?:set|with)[_-]?[\w]*?{_SETTER_SECRET_NAME}\s*\(\s*"
    rf"(['\"])(?P<quoted>[^'\"]{{4,}})\1")

SECURITY_PATTERNS = [
    *[("hardcoded-secret", "high", pat,
       f"Hardcoded {label} in source (rotate it; value redacted in reports)")
      for label, pat in _PROVIDER_SECRETS],
    *[("hardcoded-secret", "high", pat,
       f"Hardcoded {label} in source (rotate it; value redacted in reports)")
      for label, pat in _EMBEDDED_CREDENTIALS],
    ("hardcoded-secret", "high",
     re.compile(r"(?i)[\w-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*(?:['\"](?P<quoted>[^'\"]{4,})['\"]|(?P<unquoted>[^\s'\";,#]{4,}))"),
     "Hardcoded credential/secret in source"),
    # Secrets under a *quoted* key — JSON config (`"db_password": "..."`),
    # Python/PHP dicts and arrays (`{'api_key': '...'}`, `'password' => '...'`),
    # subscript assignment (`cfg["api_key"] = "..."`). The bare-name pattern
    # above misses these because a quote sits between the key and the colon,
    # so the value was neither flagged nor redacted and leaked into snippets.
    ("hardcoded-secret", "high",
     re.compile(r"(?i)['\"][\w-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b['\"]\s*(?:\]\s*)?(?:=>|[:=](?!>))\s*(?:['\"](?P<quoted>[^'\"]{4,})['\"]|(?P<unquoted>[^\s'\";,#}\]]{4,}))"),
     "Hardcoded credential/secret in source"),
    # XML element text — legacy `web.config` / Spring / Struts config
    # (`<password>...</password>`).
    ("hardcoded-secret", "high",
     re.compile(r"(?i)<[\w:.-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\b[^>]*>\s*(?P<quoted>[^<\s][^<]{3,}?)\s*</[\w:.-]+>"),
     "Hardcoded credential/secret in source"),
    *[("hardcoded-secret", "high", pat,
       "Hardcoded credential/secret in source")
      for pat in _XML_ATTR_SECRET_PATTERNS],
    # Two-argument definitions: define('DB_PASSWORD', '...') /
    # environ.setdefault('API_KEY', '...') / setProperty("db.password", "...") /
    # os.Setenv("API_KEY", "...") / SetEnvironmentVariable("DB_PASSWORD", "...")
    ("hardcoded-secret", "high", _TWO_ARG_SECRET,
     "Hardcoded credential/secret in source"),
    # Setter/builder calls: setPassword("...") / withApiKey("...") /
    # set_api_key('...') / WithPassword("...")
    ("hardcoded-secret", "high", _SETTER_SECRET,
     "Hardcoded credential/secret in source"),
    ("sql-string-concatenation", "high",
     re.compile(r"(?i)(\bSELECT\b|\bINSERT\s+INTO\b|\bUPDATE\b|\bDELETE\s+FROM\b)[^\n]*(\+\s*\w|\.\s*\$|\$\w+|%\s*\(|\.format\(|f['\"])"),
     "SQL built by string concatenation/interpolation (injection risk)"),
    ("sql-string-concatenation", "high",
     re.compile(r"(?i)\b(query|execute|exec_query|mysql_query|mysqli_query)\s*\([^\n]*(\+\s*\w|\.\s*\$|\$\w+\s*\.|%\s*\w)"),
     "Query call with concatenated/interpolated string"),
    ("eval-exec", "high",
     re.compile(r"(?<![\w.])(eval|exec)\s*\("),
     "eval/exec on (potentially) dynamic input"),
    ("weak-password-hash", "high",
     re.compile(r"(?i)\b(md5|sha1)\s*\([^\n]*(pass|pwd)"),
     "md5/sha1 used for password hashing (fast hash, no salt/KDF)"),
    ("weak-hash", "medium",
     re.compile(r"(?i)(hashlib\.(md5|sha1)\s*\(|\b(md5|sha1)\s*\()"),
     "md5/sha1 weak hash"),
    ("unsanitized-echo", "high",
     re.compile(r"\b(echo|print)\b[^\n]*\$_(GET|POST|REQUEST|COOKIE)\b"),
     "Unsanitized request data echoed (XSS risk)"),
    ("pickle-loads", "high",
     re.compile(r"\bpickle\.(loads?|Unpickler)\s*\("),
     "pickle deserialization (arbitrary code execution if input untrusted)"),
    ("php-unserialize", "medium",
     re.compile(r"\bunserialize\s*\("),
     "PHP unserialize (object injection if input untrusted)"),
    ("shell-injection-shape", "medium",
     re.compile(r"(?i)\b(os\.system|shell_exec|passthru)\s*\([^\n]*(\+|\.|\$\w)"),
     "Shell command built from dynamic string"),
]
PLACEHOLDER_RE = re.compile(r"(?i)example|placeholder|changeme|your[_-]|xxxx|test|dummy|sample|\$\{|\#\{|\$\(|os\.environ|getenv|\*{3,}")

# Files where an *unquoted* `KEY=value` really is a literal secret (.env,
# INI/YAML config). In code, `password = user_input` is a variable, not a
# hardcoded secret, so unquoted values are only flagged in these files.
CONFIG_SUFFIXES = {".env", ".ini", ".cfg", ".conf", ".config", ".yaml", ".yml", ".properties"}
_NON_SECRET_VALUES = {"true", "false", "null", "none", "nil", "yes", "no", "on", "off"}

_SECRET_KEY = (r"[\w-]*(?:password|passwd|pwd|secret|api[_-]?key|"
               r"access[_-]?token|auth[_-]?token|private[_-]?key)\b")
_REDACT_PATTERNS = [
    # provider credential shapes, wherever they appear in a snippet
    # (the private-key header itself is not secret, but key material
    # glued onto the same line after it is)
    *[(pat, "[REDACTED]") for label, pat in _PROVIDER_SECRETS
      if label != "private key"],
    (re.compile(r"(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)"
                r"(?:\s|\\[nr])*[A-Za-z0-9+/]{20,}={0,2}"),
     r"\1 [REDACTED]"),
    # key = "value" / key: 'value' / key == "value" (comparison to a literal)
    (re.compile(rf"(?i)({_SECRET_KEY}\s*(?::=|==|[:=](?!>))\s*)(['\"])[^'\"]*\2"),
     r"\1\2[REDACTED]\2"),
    # key=value (unquoted, e.g. .env) — but not $var, func(), or attr.access
    # ((?!>) keeps a PHP `=>` arrow from being eaten as `key = >value`)
    (re.compile(rf"(?i)({_SECRET_KEY}\s*[:=](?!>)\s*)(?![=$])(?![\w.]+\()(?![\w.]*(?:environ|getenv))[^\s;,#'\"]+"),
     r"\1[REDACTED]"),
    # quoted key: "db_password": "value" / {'api_key': 'value'} /
    # 'password' => 'value' (PHP array) / cfg["api_key"] = "value"
    (re.compile(rf"(?i)(['\"]{_SECRET_KEY}['\"]\s*(?:\]\s*)?(?:=>|[:=](?!>))\s*)(['\"])[^'\"]*\2"),
     r"\1\2[REDACTED]\2"),
    # quoted key with unquoted value ('password': value in YAML config);
    # func()/$var stay readable, matching the bare-key rule above
    (re.compile(rf"(?i)(['\"]{_SECRET_KEY}['\"]\s*(?:\]\s*)?(?:=>|[:=](?!>))\s*)(?![=$])(?![\w.]+\()(?![\w.]*(?:environ|getenv))[^\s;,#'\"]+"),
     r"\1[REDACTED]"),
    # XML element text: <password>value</password> (tag stays as evidence)
    (re.compile(rf"(?i)(<[\w:.-]*(?:password|passwd|pwd|secret|api[_-]?key|"
                rf"access[_-]?token|auth[_-]?token|private[_-]?key)\b[^>]*>)"
                rf"[^<]+(</[\w:.-]+>)"),
     r"\1[REDACTED]\2"),
    # XML attribute secrets: <add key="DbPassword" value="..."/> /
    # <property name="password" value="..."/> (either attribute order,
    # plus nested <value>...</value>); tag and key name stay as evidence
    *_XML_ATTR_REDACT_PATTERNS,
    # Authorization: Bearer/Basic <token> (Basic blobs were not masked)
    (re.compile(r"(?i)(\bauthorization\b['\"]?\s*\]?\s*[:=]\s*['\"]?\s*"
                r"(?:bearer|basic)\s+)[A-Za-z0-9._~+/=-]{8,}"),
     r"\1[REDACTED]"),
    (re.compile(r"(?i)\b(bearer\s+)[\w.\-]{8,}"), r"\1[REDACTED]"),
    # scheme://user:password@host — user may be empty (redis://:pass@host);
    # env/property references stay readable, matching detection placeholders
    (re.compile(r"(://[^\s/@:'\"]*:)(?!\$\{|\#\{|\$\()[^@\s/'\"]+(@)"),
     r"\1[REDACTED]\2"),
    # two-argument definitions: define('DB_PASSWORD', '...') /
    # environ.setdefault('API_KEY', '...') / setProperty("db.password", "...") /
    # os.Setenv("API_KEY", "...") / SetEnvironmentVariable("DB_PASSWORD", "...")
    # (name stays as evidence; env/property references stay readable)
    (re.compile(rf"(?i)(\b{_TWO_ARG_FUNCS}\s*\(\s*"
                rf"(['\"]){_TWO_ARG_SECRET_NAME}\2\s*,\s*(['\"]))"
                rf"(?!\$\{{|\#\{{|\$\()[^'\"]*(\3)"),
     r"\1[REDACTED]\4"),
    # setter/builder calls: setPassword("...") / withApiKey("...") /
    # set_api_key('...') (method name stays as evidence; env/property
    # references stay readable)
    (re.compile(rf"(?i)(\b(?:set|with)[_-]?[\w]*?{_SETTER_SECRET_NAME}"
                rf"\s*\(\s*(['\"]))(?!\$\{{|\#\{{|\$\()[^'\"]*(\2)"),
     r"\1[REDACTED]\3"),
]


def redact_secrets(text: str) -> str:
    """Mask credential values in a snippet before it leaves the scanner.

    Findings cite ``file:line`` so owners can find and rotate the secret;
    republishing the value itself in scan JSON / generated docs / context
    packs would spread the very credential being flagged.
    """
    for pat, repl in _REDACT_PATTERNS:
        text = pat.sub(repl, text)
    return text

BUSINESS_KEYWORDS = re.compile(
    r"(?i)\b(price|pricing|discount|tax|vat|total|subtotal|fee|charge|rate|"
    r"status|state|role|permission|admin|limit|threshold|minimum|maximum|"
    r"eligible|approve|reject|pending|shipped|cancelled|canceled|refund|"
    r"inventory|stock|quantity|balance|credit|debit|invoice|payment)\b")


def _rel(root: Path, p: Path) -> str:
    try:
        return str(p.relative_to(root))
    except ValueError:
        return str(p)


def _read(p: Path) -> str | None:
    try:
        if p.stat().st_size > MAX_FILE_BYTES:
            return None
        data = p.read_bytes()
    except OSError:
        return None
    if b"\x00" in data[:4096]:
        return None
    return data.decode("utf-8", errors="replace")


def _version_tuple(spec: str) -> tuple[int, ...] | None:
    m = re.search(r"(\d+(?:\.\d+){0,3})", spec or "")
    if not m:
        return None
    return tuple(int(x) for x in m.group(1).split("."))


def eol_flag(name: str, spec: str) -> dict | None:
    key = name.strip().lower()
    if key not in KNOWN_EOL:
        return None
    limit, note = KNOWN_EOL[key]
    ver = _version_tuple(spec)
    if ver is None:
        return None
    padded = ver + (0,) * (len(limit) - len(ver))
    if padded[:len(limit)] < limit:
        return {"risk": "eol", "note": note, "confidence": "high"}
    return None


def _parse_sql_schema(text: str, rel: str) -> list[dict]:
    tables = []
    for m in re.finditer(
            r"(?is)CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?([\w.]+)[`\"']?\s*\((.*?)\)\s*(?:ENGINE|;|$)",
            text):
        name, body = m.group(1).split(".")[-1], m.group(2)
        start_line = text[:m.start()].count("\n") + 1
        columns, fks, pk = [], [], []
        # split top-level commas
        parts, depth, cur = [], 0, ""
        for ch in body:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append(cur); cur = ""
            else:
                cur += ch
        if cur.strip():
            parts.append(cur)
        for part in parts:
            s = " ".join(part.split())
            up = s.upper()
            fk = re.search(r"(?i)FOREIGN\s+KEY\s*\(\s*[`\"']?(\w+)[`\"']?\s*\)\s*REFERENCES\s+[`\"']?([\w.]+)[`\"']?\s*\(\s*[`\"']?(\w+)", s)
            if fk:
                fks.append({"column": fk.group(1), "references_table": fk.group(2).split(".")[-1],
                            "references_column": fk.group(3)})
                continue
            if up.startswith(("PRIMARY KEY", "KEY ", "INDEX", "UNIQUE", "CONSTRAINT", "CHECK")):
                pk_m = re.search(r"(?i)PRIMARY\s+KEY\s*\(([^)]+)\)", s)
                if pk_m:
                    pk = [c.strip(" `\"'") for c in pk_m.group(1).split(",")]
                continue
            cm = re.match(r"[`\"']?(\w+)[`\"']?\s+([A-Za-z]+(?:\s*\([^)]*\))?)", s)
            if cm:
                col = {"name": cm.group(1), "type": cm.group(2).strip(),
                       "primary_key": "PRIMARY KEY" in up,
                       "not_null": "NOT NULL" in up}
                ref = re.search(r"(?i)REFERENCES\s+[`\"']?([\w.]+)[`\"']?\s*\(\s*[`\"']?(\w+)", s)
                if ref:
                    fks.append({"column": col["name"],
                                "references_table": ref.group(1).split(".")[-1],
                                "references_column": ref.group(2)})
                columns.append(col)
        for c in columns:
            if c["name"] in pk:
                c["primary_key"] = True
        tables.append({"name": name, "columns": columns, "foreign_keys": fks,
                       "file": rel, "line": start_line, "confidence": "high"})
    return tables


def _parse_dependencies(root: Path, files: list[Path]) -> list[dict]:
    deps = []
    for p in files:
        rel, name = _rel(root, p), p.name
        text = _read(p)
        if text is None:
            continue
        if name == "requirements.txt" or (name.startswith("requirements") and name.endswith(".txt")):
            for i, raw in enumerate(text.splitlines(), 1):
                line = raw.split("#")[0].strip()
                if not line or line.startswith("-"):
                    continue
                m = re.match(r"([A-Za-z0-9_.\-]+)\s*(.*)", line)
                if m:
                    deps.append(_dep(m.group(1), m.group(2).strip() or "(unpinned)",
                                     rel, i, "pip"))
        elif name == "package.json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for section in ("dependencies", "devDependencies"):
                for dep_name, spec in sorted((data.get(section) or {}).items()):
                    deps.append(_dep(dep_name, str(spec), rel, _find_line(text, dep_name), "npm"))
            engines = data.get("engines") or {}
            if engines.get("node"):
                deps.append(_dep("node", str(engines["node"]), rel,
                                 _find_line(text, "node"), "runtime"))
        elif name == "composer.json":
            try:
                data = json.loads(text)
            except ValueError:
                continue
            for section in ("require", "require-dev"):
                for dep_name, spec in sorted((data.get(section) or {}).items()):
                    kind = "runtime" if dep_name == "php" else "composer"
                    deps.append(_dep(dep_name, str(spec), rel, _find_line(text, dep_name), kind))
        elif name in ("Pipfile", "pyproject.toml") and "python" in text.lower():
            m = re.search(r"(?i)python[\"']?\s*[=:]\s*[\"']([^\"']+)[\"']", text)
            if m:
                deps.append(_dep("python", m.group(1), rel,
                                 text[:m.start()].count("\n") + 1, "runtime"))
    return sorted(deps, key=lambda d: (d["file"], d["line"], d["name"]))


def _find_line(text: str, needle: str) -> int:
    for i, line in enumerate(text.splitlines(), 1):
        if needle in line:
            return i
    return 1


def _dep(name: str, spec: str, rel: str, line: int, ecosystem: str) -> dict:
    d = {"name": name, "spec": spec, "file": rel, "line": line,
         "ecosystem": ecosystem, "confidence": "high"}
    flag = eol_flag(name, spec)
    if flag:
        d.update(flag)
    return d


def _git_archaeology(root: Path) -> dict | None:
    if not (root / ".git").exists():
        return None
    env = dict(os.environ, GIT_OPTIONAL_LOCKS="0")
    try:
        out = subprocess.run(
            ["git", "-C", str(root), "log", "--no-color",
             "--pretty=format:%H|%an|%ad", "--date=short", "--name-only"],
            capture_output=True, text=True, timeout=30, env=env)
    except (OSError, subprocess.TimeoutExpired):
        return {"error": "git log failed or timed out", "confidence": "low"}
    if out.returncode != 0:
        return {"error": (out.stderr or "git log failed").strip()[:200],
                "confidence": "low"}
    commits, authors, dates, churn = 0, Counter(), [], Counter()
    for line in out.stdout.splitlines():
        if re.match(r"^[0-9a-f]{7,40}\|", line):
            commits += 1
            parts = line.split("|")
            if len(parts) >= 3:
                authors[parts[1]] += 1
                dates.append(parts[2])
        elif line.strip():
            churn[line.strip()] += 1
    if commits == 0:
        return {"commit_count": 0, "confidence": "medium"}
    return {
        "commit_count": commits,
        "first_commit": min(dates) if dates else None,
        "last_commit": max(dates) if dates else None,
        "authors": [{"name": n, "commits": c} for n, c in authors.most_common()],
        "author_count": len(authors),
        "hotspots": [{"file": f, "changes": c} for f, c in churn.most_common(15)],
        "confidence": "high",
    }


def scan(root: str | Path) -> dict:
    root = Path(root).expanduser().resolve()
    if not root.exists():
        raise FileNotFoundError(f"path does not exist: {root}")
    if root.is_file():
        files = [root]
        base = root.parent
    else:
        base = root
        files = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fn in sorted(filenames):
                files.append(Path(dirpath) / fn)
        files.sort()

    languages: dict[str, dict] = {}
    entry_points, routes, symbols, tables = [], [], [], []
    security, business, modules_map = [], [], defaultdict(list)
    imports: list[dict] = []
    total_lines = total_loc = 0
    scanned = 0

    for p in files:
        rel = _rel(base, p)
        lang = LANGUAGES.get(p.suffix.lower(), "Other")
        text = _read(p)
        if text is None:
            continue
        scanned += 1
        lines = text.splitlines()
        loc = sum(1 for ln in lines if ln.strip())
        total_lines += len(lines); total_loc += loc
        entry = languages.setdefault(lang, {"files": 0, "lines": 0, "loc": 0})
        entry["files"] += 1; entry["lines"] += len(lines); entry["loc"] += loc

        module = rel.split("/")[0] if "/" in rel else "(root)"
        if p.suffix.lower() in CODE_EXTS or p.name in ENTRY_NAMES:
            modules_map[module].append(rel)

        if p.name in ENTRY_NAMES:
            entry_points.append({"file": rel, "line": 1, "kind": "conventional-name",
                                 "confidence": "medium",
                                 "evidence": f"{rel}:1"})
        for i, line in enumerate(lines, 1):
            if "__name__" in line and "__main__" in line:
                entry_points.append({"file": rel, "line": i, "kind": "python-main-guard",
                                     "confidence": "high", "evidence": f"{rel}:{i}"})
            if re.search(r"\bapp\.run\s*\(", line):
                entry_points.append({"file": rel, "line": i, "kind": "flask-run",
                                     "confidence": "high", "evidence": f"{rel}:{i}"})

            for pat, framework in ROUTE_PATTERNS:
                for m in pat.finditer(line):
                    method = m.group(1).upper()
                    if method == "ROUTE":
                        methods = m.group(3) if m.lastindex and m.lastindex >= 3 else None
                        method = ",".join(re.findall(r"[A-Za-z]+", methods)).upper() if methods else "GET"
                    elif method in ("PATH", "RE_PATH", "URL"):
                        method = "ANY"
                    routes.append({"method": method, "path": m.group(2),
                                   "framework": framework, "file": rel, "line": i,
                                   "confidence": "high", "evidence": f"{rel}:{i}"})

            stripped = line.strip()
            is_comment = stripped.startswith(("#", "//", "*", "--"))
            if stripped:
                seen_kinds = set()
                for idx, (kind, severity, pat, desc) in enumerate(SECURITY_PATTERNS):
                    # Commented-out code is not a finding, but a provider
                    # credential in a comment is still a live credential
                    # (and a private-key header itself starts with "--").
                    if is_comment and idx >= (len(_PROVIDER_SECRETS)
                                              + len(_EMBEDDED_CREDENTIALS)):
                        continue
                    if kind in seen_kinds:
                        continue
                    m = pat.search(line)
                    if not m:
                        continue
                    if kind == "hardcoded-secret":
                        if "quoted" not in m.re.groupindex:
                            # provider credential shape: the match itself
                            # is the secret, whatever the variable is called
                            if PLACEHOLDER_RE.search(m.group(0)):
                                continue
                            quoted = unquoted = None
                        else:
                            quoted = m.group("quoted")
                            unquoted = (m.group("unquoted")
                                        if "unquoted" in m.re.groupindex
                                        else None)
                            value = quoted if quoted is not None else unquoted
                            if PLACEHOLDER_RE.search(value):
                                continue
                        if unquoted is not None:
                            # `password = user_input` in code is a variable,
                            # not a literal; unquoted literals only count
                            # in config files (.env, INI, YAML, ...).
                            is_config = (p.name.startswith(".env")
                                         or p.suffix.lower() in CONFIG_SUFFIXES)
                            if (not is_config
                                    or value.lower() in _NON_SECRET_VALUES
                                    or value.replace(".", "", 1).isdigit()):
                                continue
                    # weak-hash is subsumed by weak-password-hash on same line
                    if kind == "weak-hash" and "weak-password-hash" in seen_kinds:
                        continue
                    seen_kinds.add(kind)
                    security.append({"kind": kind, "severity": severity,
                                     "description": desc, "file": rel, "line": i,
                                     "evidence": f"{rel}:{i}",
                                     "snippet": redact_secrets(stripped)[:160],
                                     "confidence": "high" if severity == "high" else "medium"})

            if (re.search(r"\b(if|elif|while|case|when)\b", line)
                    and BUSINESS_KEYWORDS.search(line)) or \
               (BUSINESS_KEYWORDS.search(line) and re.search(r"['\"](pending|approved|rejected|shipped|cancelled|active|inactive|paid|unpaid)['\"]", line, re.I)):
                business.append({"file": rel, "line": i, "evidence": f"{rel}:{i}",
                                 "snippet": redact_secrets(stripped)[:160], "confidence": "medium"})

            imp = re.match(r"\s*(?:from\s+([\w.]+)\s+import|import\s+([\w.]+))", line)
            if imp and p.suffix == ".py":
                imports.append({"from_file": rel, "to": imp.group(1) or imp.group(2),
                                "line": i, "evidence": f"{rel}:{i}"})
            imp2 = re.search(r"(?:require|include)(?:_once)?\s*\(?\s*['\"]([^'\"]+)['\"]", line)
            if imp2 and p.suffix == ".php":
                imports.append({"from_file": rel, "to": imp2.group(1),
                                "line": i, "evidence": f"{rel}:{i}"})
            imp3 = re.search(r"(?:require\(\s*['\"]([^'\"]+)['\"]|from\s+['\"]([^'\"]+)['\"])", line)
            if imp3 and p.suffix.lower() in (".js", ".ts", ".mjs", ".cjs", ".tsx", ".jsx"):
                imports.append({"from_file": rel, "to": imp3.group(1) or imp3.group(2),
                                "line": i, "evidence": f"{rel}:{i}"})

        if p.suffix.lower() == ".py":
            try:
                tree = ast.parse(text)  # parse only — never executed
            except SyntaxError as exc:
                symbols.append({"kind": "parse-error", "name": p.name, "file": rel,
                                "line": exc.lineno or 1, "confidence": "high",
                                "evidence": f"{rel}:{exc.lineno or 1}",
                                "detail": f"Python syntax error (possibly Python 2): {exc.msg}"})
                tree = None
            if tree is not None:
                for node in ast.walk(tree):
                    if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        symbols.append({
                            "kind": "function", "name": node.name, "file": rel,
                            "line": node.lineno,
                            "args": [a.arg for a in node.args.args],
                            "decorators": [ast.unparse(d)[:80] for d in node.decorator_list],
                            "doc": (ast.get_docstring(node) or "").splitlines()[0][:120]
                                   if ast.get_docstring(node) else "",
                            "confidence": "high", "evidence": f"{rel}:{node.lineno}"})
                    elif isinstance(node, ast.ClassDef):
                        symbols.append({
                            "kind": "class", "name": node.name, "file": rel,
                            "line": node.lineno,
                            "bases": [ast.unparse(b)[:60] for b in node.bases],
                            "confidence": "high", "evidence": f"{rel}:{node.lineno}"})

        if p.suffix.lower() == ".sql":
            tables.extend(_parse_sql_schema(text, rel))

    # dedupe entry points / routes / security
    def dedupe(items, keys):
        seen, out = set(), []
        for it in items:
            k = tuple(it.get(x) for x in keys)
            if k not in seen:
                seen.add(k); out.append(it)
        return out

    entry_points = dedupe(sorted(entry_points, key=lambda x: (x["file"], x["line"])),
                          ("file", "line", "kind"))
    routes = dedupe(sorted(routes, key=lambda x: (x["file"], x["line"], x["path"])),
                    ("file", "line", "method", "path"))
    security = dedupe(sorted(security, key=lambda x: (x["file"], x["line"], x["kind"])),
                      ("file", "line", "kind"))
    symbols.sort(key=lambda x: (x["file"], x["line"], x["name"]))
    tables.sort(key=lambda x: (x["file"], x["line"], x["name"]))
    business = dedupe(sorted(business, key=lambda x: (x["file"], x["line"])),
                      ("file", "line"))[:200]
    deps = _parse_dependencies(base, files)
    git = _git_archaeology(base) if base.is_dir() else None

    modules = [{"name": name, "files": sorted(fs), "file_count": len(fs)}
               for name, fs in sorted(modules_map.items())]

    unknowns = []
    if not routes:
        unknowns.append("No HTTP routes detected — app may use a framework/pattern not covered, or be a CLI/library.")
    if not tables:
        unknowns.append("No SQL DDL found — schema may live in a live DB, ORM models, or migrations not present.")
    if not entry_points:
        unknowns.append("No conventional entry point detected.")
    if git is None:
        unknowns.append("No .git directory — age, authorship and churn hotspots unknown.")
    if any(s["kind"] == "parse-error" for s in symbols):
        unknowns.append("Some Python files failed to parse (possibly Python 2 syntax) — symbols there are incomplete.")
    unknowns.append("Runtime behavior, config/env values, and external services cannot be known from static analysis alone.")

    return {
        "tool": "legacyforge", "version": __version__, "root": str(base),
        "file_count": scanned, "total_lines": total_lines, "total_loc": total_loc,
        "languages": dict(sorted(languages.items(), key=lambda kv: -kv[1]["loc"])),
        "entry_points": entry_points, "routes": routes, "symbols": symbols,
        "tables": tables, "dependencies": deps,
        "eol_dependencies": [d for d in deps if d.get("risk") == "eol"],
        "security_findings": security, "business_rule_candidates": business,
        "modules": modules, "imports": imports, "git": git, "unknowns": unknowns,
    }
