import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from legacyforge import __version__
from legacyforge.cli import main
from legacyforge.generators import (generate_context, generate_docs,
                                    generate_plan, generate_tests, task_to_yaml)
from legacyforge.scanner import eol_flag, redact_secrets, scan

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "legacy-shop"


def run_cli(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class ScanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = scan(EXAMPLE)

    def test_version(self):
        self.assertEqual(__version__, "0.1.8")
        # scan output must report the package version, not a stale literal
        self.assertEqual(self.s["version"], __version__)

    def test_languages_and_loc(self):
        for lang in ("Python", "PHP", "SQL", "JavaScript"):
            self.assertIn(lang, self.s["languages"])
            self.assertGreater(self.s["languages"][lang]["loc"], 0)
        self.assertGreater(self.s["total_loc"], 50)

    def test_entry_points(self):
        files = {e["file"] for e in self.s["entry_points"]}
        self.assertIn("index.php", files)
        self.assertIn("app.py", files)
        self.assertTrue(all(":" in e["evidence"] for e in self.s["entry_points"]))

    def test_routes_all_frameworks(self):
        paths = {(r["method"], r["path"]) for r in self.s["routes"]}
        self.assertIn(("GET,POST", "/products"), paths)          # Flask
        self.assertIn(("GET", "/orders/<int:order_id>"), paths)  # FastAPI-style
        self.assertIn(("GET", "/shop/products"), paths)          # Laravel
        self.assertIn(("POST", "/api/orders"), paths)            # Express
        self.assertTrue(all(r["confidence"] == "high" for r in self.s["routes"]))

    def test_django_routes(self):
        with tempfile.TemporaryDirectory() as td:
            Path(td, "urls.py").write_text(
                "from django.urls import path, re_path\n"
                "urlpatterns = [path('items/', v), re_path(r'^old/$', w)]\n")
            s = scan(td)
            self.assertEqual({r["path"] for r in s["routes"]}, {"items/", "^old/$"})

    def test_python_ast_symbols(self):
        names = {(x["kind"], x["name"]) for x in self.s["symbols"]}
        self.assertIn(("function", "list_products"), names)
        self.assertIn(("class", "OrderService"), names)
        fn = next(x for x in self.s["symbols"] if x["name"] == "total_with_tax")
        self.assertEqual(fn["args"], ["self", "subtotal", "tax_rate"])

    def test_schema_tables_columns_fks(self):
        tables = {t["name"]: t for t in self.s["tables"]}
        self.assertEqual(set(tables), {"customers", "products", "orders", "order_items"})
        cols = {c["name"]: c for c in tables["customers"]["columns"]}
        self.assertTrue(cols["id"]["primary_key"])
        self.assertTrue(cols["email"]["not_null"])
        fk = tables["orders"]["foreign_keys"][0]
        self.assertEqual((fk["column"], fk["references_table"]), ("customer_id", "customers"))
        self.assertEqual(len(tables["order_items"]["foreign_keys"]), 2)

    def test_dependencies_and_eol(self):
        names = {d["name"].lower() for d in self.s["dependencies"]}
        self.assertTrue({"flask", "jquery", "php", "laravel/framework"} <= names)
        eol = {d["name"].lower() for d in self.s["eol_dependencies"]}
        self.assertTrue({"flask", "jquery", "php", "node"} <= eol)

    def test_eol_flag_unit(self):
        self.assertIsNotNone(eol_flag("php", "^7.2"))
        self.assertIsNone(eol_flag("php", "^8.2"))
        self.assertIsNotNone(eol_flag("jquery", "1.12.4"))
        self.assertIsNone(eol_flag("unknown-pkg", "0.1"))

    def test_security_findings(self):
        kinds = {f["kind"] for f in self.s["security_findings"]}
        for expected in ("hardcoded-secret", "sql-string-concatenation", "eval-exec",
                         "weak-password-hash", "unsanitized-echo", "pickle-loads"):
            self.assertIn(expected, kinds)
        for f in self.s["security_findings"]:
            self.assertRegex(f["evidence"], r"^.+:\d+$")
            self.assertIn(f["confidence"], ("high", "medium", "low"))

    def test_secret_values_never_leak_into_output(self):
        secret = "s3cr3t-live-value-123"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "app.py").write_text(
                f'DB_PASSWORD = "{secret}"\n'
                "API_KEY = 'sk-live-abcdef123456'\n"
                'headers = {"Authorization": "Bearer abcdef1234567890"}\n'
                'url = "mysql://shop:hunter2pass@db.internal/shop"\n')
            (td / ".env").write_text(f"DB_PASSWORD={secret}\nDEBUG=true\n")
            s = scan(td)
            blob = json.dumps(s)
            self.assertNotIn(secret, blob)
            self.assertNotIn("sk-live-abcdef123456", blob)
            self.assertNotIn("hunter2pass", blob)
            findings = [f for f in s["security_findings"]
                        if f["kind"] == "hardcoded-secret"]
            # quoted in code, unquoted in .env, Authorization header and
            # URL-embedded credential all flagged, evidence kept
            self.assertEqual({f["evidence"] for f in findings},
                             {"app.py:1", "app.py:2", "app.py:3", "app.py:4",
                              ".env:1"})
            self.assertTrue(all("[REDACTED]" in f["snippet"] for f in findings))
            # generated docs/context must not republish the value either
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)

    def test_provider_credentials_detected_and_redacted(self):
        # Built dynamically so no literal credential shape lands in the repo.
        tokens = [
            "AKIA" + "1234567890ABCDEF",                 # AWS access key ID
            "ghp_" + "A1b2" * 9,                         # GitHub token
            "github_pat_" + "Ab1_" * 8,                  # GitHub fine-grained
            "xoxb-" + "1234567890-abcdefghij",           # Slack
            "AIza" + "Ab1_-" * 7,                        # Google API key
            "sk_live_" + "Ab1" * 8,                      # Stripe live
            "sk-ant-" + "Ab1_-" * 6,                     # AI provider
            "eyJ" + "a" * 12 + "." + "b" * 12 + "." + "c" * 12,  # JWT
        ]
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            # innocuous variable names: key-name pattern alone misses these
            lines = [f'v{i} = "{t}"' for i, t in enumerate(tokens)]
            lines.append('if total > 0 and v == "' + tokens[1] + '": pass')
            lines.append("-----BEGIN RSA " + "PRIVATE KEY-----")
            lines.append("# old key, rotate later: " + tokens[0])
            (td / "creds.py").write_text("\n".join(lines) + "\n")
            s = scan(td)
            blob = json.dumps(s)
            for t in tokens:
                self.assertNotIn(t, blob)
            findings = [f for f in s["security_findings"]
                        if f["kind"] == "hardcoded-secret"]
            # one finding per token line + business-rule line + private key
            # + commented-out token (still a live credential)
            self.assertEqual(len(findings), len(tokens) + 3)
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                or "PRIVATE KEY" in f["snippet"]
                                for f in findings))
            # business-rule snippet must not republish the token either
            self.assertTrue(s["business_rule_candidates"])
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                text = f.read_text()
                for t in tokens:
                    self.assertNotIn(t, text, f)

    def test_provider_placeholder_not_flagged(self):
        with tempfile.TemporaryDirectory() as td:
            # AWS documentation example key is a placeholder, not a finding
            Path(td, "a.py").write_text(
                'aws = "AKIA' + "IOSFODNN7EXAMPLE" + '"\n')
            s = scan(td)
            self.assertEqual(
                [f for f in s["security_findings"]
                 if f["kind"] == "hardcoded-secret"], [])

    def test_quoted_key_and_xml_secrets_detected_and_redacted(self):
        secret = "fake-quoted-secret-98765"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "config.json").write_text(
                '{\n  "db_password": "' + secret + '",\n'
                '  "password_hint": "Enter your password",\n'
                '  "api_key": "your-api-key-here"\n}\n')
            (td / "settings.py").write_text(
                "CFG = {'api_key': '" + secret + "'}\n"
                'cfg["db_password"] = "' + secret + '"\n'
                "if status == 'paid': cfg = {'password': '" + secret + "'}\n"
                "CFG2 = {'password': user_input}\n")
            (td / "web.config").write_text(
                "<configuration><password>" + secret + "</password>\n"
                '<add key="db" connectionString="Server=db;Password='
                + secret + ';" /></configuration>\n')
            (td / "arr.php").write_text(
                "<?php $c = ['password' => '" + secret + "'];\n")
            s = scan(td)
            self.assertNotIn(secret, json.dumps(s))
            findings = [f for f in s["security_findings"]
                         if f["kind"] == "hardcoded-secret"]
            # JSON quoted key, dict, subscript, business-rule line, XML
            # element, .config connection string, PHP array — but not the
            # password_hint, the placeholder, or the variable dict value
            self.assertEqual({f["evidence"] for f in findings},
                             {"config.json:2", "settings.py:1", "settings.py:2",
                              "settings.py:3", "web.config:1", "web.config:2",
                              "arr.php:1"})
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                for f in findings))
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)

    def test_xml_attribute_secrets_detected_and_redacted(self):
        secret = "fake-attr-secret-98765"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "web.config").write_text(
                '<add key="DbPassword" value="' + secret + '" />\n'
                '<add value="' + secret + '" key="api_key" />\n'
                "<add key='apiKey' value='" + secret + "' />\n"
                '<setting name="Password" serializeAs="String"><value>'
                + secret + "</value></setting>\n"
                '<add key="Theme" value="dark-blue" />\n'
                '<add key="password_hint" value="Enter your password" />\n'
                '<add key="DbPassword" value="${DB_PASSWORD}" />\n'
                '<add key="DbPassword" value="********" />\n'
                '<add key="api_key" value="your-api-key-here" />\n'
                '<add key="DbPassword" value="' + secret
                + '" /> <!-- status "paid" -->\n')
            (td / "applicationContext.xml").write_text(
                '<property name="password" value="' + secret + '"/>\n'
                '<property name="apiKey"><value>' + secret
                + "</value></property>\n"
                '<property name="password" value="#{db.password}"/>\n')
            s = scan(td)
            self.assertNotIn(secret, json.dumps(s))
            findings = [f for f in s["security_findings"]
                         if f["kind"] == "hardcoded-secret"]
            # appSettings (both orders, both quote styles), nested
            # <value>, Spring property (attribute + nested), and the
            # business-rule line — but not the non-secret key, the hint,
            # env/property references, the mask, or the placeholder
            self.assertEqual(
                {f["evidence"] for f in findings},
                {"web.config:1", "web.config:2", "web.config:3",
                 "web.config:4", "web.config:10",
                 "applicationContext.xml:1", "applicationContext.xml:2"})
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                for f in findings))
            # business-rule snippet must not republish the value either
            self.assertTrue(s["business_rule_candidates"])
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)

    def test_embedded_url_and_auth_header_secrets(self):
        secret = "fake-embedded-secret-98765"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "config.py").write_text(
                'DATABASE_URL = "postgres://app:' + secret
                + '@db.internal:5432/prod"\n'
                'REDIS_URL = "redis://:' + secret + '@cache.internal/0"\n'
                'AMQP_URL = "amqp://guest:' + secret + '@mq.internal/vh"\n'
                'H1 = {"Authorization": "Bearer ' + secret + '"}\n'
                'H2 = {"Authorization": "Basic ' + secret + '=="}\n'
                "# old db: mysql://shop:" + secret + "@old-db/shop\n"
                "if status == 'paid': u = 'redis://:" + secret
                + "@cache/0'\n")
            (td / "deploy.sh").write_text(
                'curl -H "Authorization: Bearer ' + secret
                + '" https://api.internal/x\n')
            (td / "clean.py").write_text(
                'U1 = "postgres://app:${DB_PASSWORD}@db/prod"\n'
                'U2 = "redis://:********@cache/0"\n'
                'U3 = "https://example.com:8080/path@x"\n'
                'U4 = "https://user@example.com/"\n'
                'U5 = "postgres://app:your-password@db/prod"\n'
                'H1 = {"Authorization": "Bearer ${TOKEN}"}\n'
                'H2 = {"Authorization": "Bearer <token>"}\n'
                'H3 = {"Authorization": "Bearer " + token}\n')
            s = scan(td)
            self.assertNotIn(secret, json.dumps(s))
            findings = [f for f in s["security_findings"]
                         if f["kind"] == "hardcoded-secret"]
            # URL-embedded (incl. empty-user redis and commented-out),
            # Authorization Bearer/Basic, curl header, business-rule
            # line — but not env references, masks, placeholders, plain
            # host:port URLs, or variable-built headers
            self.assertEqual(
                {f["evidence"] for f in findings},
                {"config.py:%d" % i for i in range(1, 8)} | {"deploy.sh:1"})
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                for f in findings))
            # host stays as evidence; only the credential is masked
            self.assertTrue(any("redis://:[REDACTED]@cache.internal"
                                in f["snippet"] for f in findings))
            self.assertTrue(s["business_rule_candidates"])
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)

    def test_two_argument_definition_secrets_detected_and_redacted(self):
        secret = "s3cr3t-value-12345"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "wp-config.php").write_text(
                "<?php\n"
                "define('DB_PASSWORD', '" + secret + "');\n"
                'define("AUTH_KEY", "' + secret + '");\n'
                "define( 'SECURE_AUTH_SALT', '" + secret + "' );\n"
                "define('DB_HOST', 'localhost');\n"
                "define('PASSWORD_HINT', 'Enter your password');\n"
                "define('DB_PASSWORD', getenv('DB_PASSWORD'));\n"
                "define('API_KEY', 'your-api-key-here');\n"
                "if ($status == 'paid') define('DB_PASSWORD', '"
                + secret + "');\n")
            (td / "settings.py").write_text(
                "import os\n"
                "os.environ.setdefault('API_KEY', '" + secret + "')\n")
            (td / "App.java").write_text(
                'System.setProperty("db.password", "' + secret + '");\n')
            s = scan(td)
            self.assertNotIn(secret, json.dumps(s))
            findings = [f for f in s["security_findings"]
                        if f["kind"] == "hardcoded-secret"]
            # PHP define (password, auth key, salt, business-rule line),
            # Python setdefault, Java setProperty — but not the non-secret
            # constant, the hint, the getenv value, or the placeholder
            self.assertEqual(
                {f["evidence"] for f in findings},
                {"wp-config.php:2", "wp-config.php:3", "wp-config.php:4",
                 "wp-config.php:9", "settings.py:2", "App.java:1"})
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                for f in findings))
            # business-rule snippet must not republish the value either
            self.assertTrue(s["business_rule_candidates"])
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)
        self.assertEqual(
            redact_secrets("define('DB_PASSWORD', 'abc12345');"),
            "define('DB_PASSWORD', '[REDACTED]');")
        self.assertEqual(
            redact_secrets("define('DB_HOST', 'localhost');"),
            "define('DB_HOST', 'localhost');")

    def test_setter_builder_secrets_detected_and_redacted(self):
        secret = "s3cr3t-value-12345"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "App.java").write_text(
                'dataSource.setPassword("' + secret + '");\n'
                'builder.withApiKey("' + secret + '");\n'
                'dataSource.setUsername("shop-admin");\n'
                'dataSource.setPasswordHint("Enter your password");\n'
                'dataSource.setPasswordEncoder(bcryptEncoder);\n'
                'dataSource.setPassword(envPassword);\n'
                'dataSource.setPassword(getenv("DB_PASSWORD"));\n'
                'dataSource.setPassword("${DB_PASSWORD}");\n'
                'dataSource.setPassword("your-password-here");\n'
                'if (status == "paid") dataSource.setDbPassword("'
                + secret + '");\n')
            (td / "client.py").write_text(
                "client.set_api_key('" + secret + "')\n")
            (td / "Client.php").write_text(
                "<?php\n$c->setClientSecret('" + secret + "');\n")
            (td / "Program.cs").write_text(
                'builder.WithPassword("' + secret + '");\n')
            s = scan(td)
            self.assertNotIn(secret, json.dumps(s))
            findings = [f for f in s["security_findings"]
                        if f["kind"] == "hardcoded-secret"]
            # setter/builder literals across Java, Python, PHP and C# —
            # but not the username, the hint, the encoder, variable /
            # getenv / env-reference values, or the placeholder
            self.assertEqual(
                {f["evidence"] for f in findings},
                {"App.java:1", "App.java:2", "App.java:10",
                 "client.py:1", "Client.php:2", "Program.cs:1"})
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                for f in findings))
            # business-rule snippet must not republish the value either
            self.assertTrue(s["business_rule_candidates"])
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)
        self.assertEqual(
            redact_secrets('dataSource.setPassword("abc12345");'),
            'dataSource.setPassword("[REDACTED]");')
        self.assertEqual(
            redact_secrets("client.set_api_key('abc12345')"),
            "client.set_api_key('[REDACTED]')")
        self.assertEqual(
            redact_secrets('dataSource.setUsername("shop-admin");'),
            'dataSource.setUsername("shop-admin");')
        self.assertEqual(
            redact_secrets('dataSource.setPassword("${DB_PASSWORD}");'),
            'dataSource.setPassword("${DB_PASSWORD}");')

    def test_env_setter_secrets_detected_and_redacted(self):
        secret = "s3cr3t-value-12345"
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            (td / "main.go").write_text(
                'os.Setenv("API_KEY", "' + secret + '")\n'
                'os.Setenv("DB_HOST", "db.internal")\n'
                'os.Setenv("API_KEY", os.Getenv("API_KEY"))\n'
                'os.Setenv("DB_PASSWORD", "${DB_PASSWORD}")\n'
                'os.Setenv("PASSWORD_HINT", "Enter your password")\n'
                'if status == "paid" { os.Setenv("DB_PASSWORD", "'
                + secret + '") }\n')
            (td / "Program.cs").write_text(
                'Environment.SetEnvironmentVariable("DB_PASSWORD", "'
                + secret + '");\n')
            (td / "boot.py").write_text(
                "os.putenv('API_KEY', '" + secret + "')\n"
                "os.putenv('API_KEY', 'your-api-key-here')\n")
            (td / "boot.php").write_text(
                "<?php\napache_setenv('CLIENT_SECRET', '" + secret + "');\n")
            (td / "boot.c").write_text(
                'setenv("DB_PASSWORD", "' + secret + '", 1);\n')
            s = scan(td)
            self.assertNotIn(secret, json.dumps(s))
            findings = [f for f in s["security_findings"]
                        if f["kind"] == "hardcoded-secret"]
            # env-setter literals across Go, C#, Python, PHP and C —
            # but not the non-secret name, the getenv() value, the
            # env reference, the hint, or the placeholder
            self.assertEqual(
                {f["evidence"] for f in findings},
                {"main.go:1", "main.go:6", "Program.cs:1", "boot.py:1",
                 "boot.php:2", "boot.c:1"})
            self.assertTrue(all("[REDACTED]" in f["snippet"]
                                for f in findings))
            # business-rule snippet must not republish the value either
            self.assertTrue(s["business_rule_candidates"])
            generate_docs(s, td / "docs")
            generate_context(s, td / "ctx")
            for f in list((td / "docs").glob("*.md")) + \
                    list((td / "ctx").rglob("*.md")):
                self.assertNotIn(secret, f.read_text(), f)
        self.assertEqual(
            redact_secrets('os.Setenv("API_KEY", "abc12345")'),
            'os.Setenv("API_KEY", "[REDACTED]")')
        self.assertEqual(
            redact_secrets("os.putenv('API_KEY', 'abc12345')"),
            "os.putenv('API_KEY', '[REDACTED]')")
        self.assertEqual(
            redact_secrets('os.Setenv("DB_HOST", "db.internal")'),
            'os.Setenv("DB_HOST", "db.internal")')
        self.assertEqual(
            redact_secrets('os.Setenv("DB_PASSWORD", "${DB_PASSWORD}")'),
            'os.Setenv("DB_PASSWORD", "${DB_PASSWORD}")')

    def test_unquoted_secret_only_in_config_files(self):
        with tempfile.TemporaryDirectory() as td:
            # variable assignment in code is not a hardcoded secret
            Path(td, "a.py").write_text("password = user_input\n"
                                        "api_key = os.environ['API_KEY']\n")
            s = scan(td)
            self.assertEqual(
                [f for f in s["security_findings"]
                 if f["kind"] == "hardcoded-secret"], [])

    def test_redact_secrets_shapes(self):
        self.assertEqual(redact_secrets('password = "abc12345"'),
                         'password = "[REDACTED]"')
        self.assertEqual(redact_secrets("DB_PASSWORD=abc12345"),
                         "DB_PASSWORD=[REDACTED]")
        self.assertEqual(redact_secrets('if password == "abc12345":'),
                         'if password == "[REDACTED]":')
        # quoted keys (JSON / dict / PHP array / subscript) and XML elements
        self.assertEqual(redact_secrets('"db_password": "abc12345"'),
                         '"db_password": "[REDACTED]"')
        self.assertEqual(redact_secrets("{'api_key': 'abc12345'}"),
                         "{'api_key': '[REDACTED]'}")
        self.assertEqual(redact_secrets("'password' => 'abc12345'"),
                         "'password' => '[REDACTED]'")
        self.assertEqual(redact_secrets('cfg["api_key"] = "abc12345"'),
                         'cfg["api_key"] = "[REDACTED]"')
        self.assertEqual(redact_secrets("<password>abc12345</password>"),
                         "<password>[REDACTED]</password>")
        # XML attribute pairs (appSettings / Spring, either order, nested)
        self.assertEqual(
            redact_secrets('<add key="DbPassword" value="abc12345" />'),
            '<add key="DbPassword" value="[REDACTED]" />')
        self.assertEqual(
            redact_secrets('<add value="abc12345" key="api_key" />'),
            '<add value="[REDACTED]" key="api_key" />')
        self.assertEqual(
            redact_secrets('<property name="password" value="abc12345"/>'),
            '<property name="password" value="[REDACTED]"/>')
        self.assertEqual(
            redact_secrets('<property name="apiKey"><value>abc12345'
                           "</value></property>"),
            '<property name="apiKey"><value>[REDACTED]'
            "</value></property>")
        # URL-embedded credentials (incl. empty-user redis) and
        # Authorization Basic/Bearer; env references stay readable
        self.assertEqual(
            redact_secrets("postgres://app:abc12345@db.internal/prod"),
            "postgres://app:[REDACTED]@db.internal/prod")
        self.assertEqual(redact_secrets("redis://:abc12345@cache/0"),
                         "redis://:[REDACTED]@cache/0")
        self.assertEqual(
            redact_secrets("postgres://app:${DB_PASSWORD}@db/prod"),
            "postgres://app:${DB_PASSWORD}@db/prod")
        self.assertEqual(
            redact_secrets('"Authorization": "Basic YWRtaW46cGFzcw=="'),
            '"Authorization": "Basic [REDACTED]"')
        self.assertEqual(redact_secrets("https://example.com:8080/path@x"),
                         "https://example.com:8080/path@x")
        # non-secret keys and env references stay readable
        self.assertEqual(redact_secrets('<add key="Theme" value="dark" />'),
                         '<add key="Theme" value="dark" />')
        self.assertEqual(
            redact_secrets('<add key="DbPassword" value="${DB_PASSWORD}" />'),
            '<add key="DbPassword" value="${DB_PASSWORD}" />')
        self.assertEqual(redact_secrets("{'password': get_password()}"),
                         "{'password': get_password()}")
        self.assertEqual(redact_secrets('"status": "paid"'),
                         '"status": "paid"')
        # non-literals stay readable
        self.assertEqual(redact_secrets("password = get_password()"),
                         "password = get_password()")
        self.assertEqual(redact_secrets("$conn = connect($db_password)"),
                         "$conn = connect($db_password)")
        # private-key header alone is evidence, not secret; glued key
        # material on the same line is masked
        header = "-----BEGIN RSA " + "PRIVATE KEY-----"
        self.assertEqual(redact_secrets(header), header)
        glued = redact_secrets(header + " " + "Ab1+/Cd2" * 8)
        self.assertTrue(glued.startswith(header))
        self.assertIn("[REDACTED]", glued)
        self.assertNotIn("Ab1+/Cd2", glued)

    def test_business_rule_candidates(self):
        self.assertTrue(self.s["business_rule_candidates"])
        self.assertTrue(all(":" in b["evidence"]
                            for b in self.s["business_rule_candidates"]))

    def test_deterministic(self):
        again = scan(EXAMPLE)
        self.assertEqual(json.dumps(self.s, sort_keys=True),
                         json.dumps(again, sort_keys=True))

    def test_never_executes_scanned_code(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td, "PWNED")
            Path(td, "evil.py").write_text(
                f"open({str(marker)!r}, 'w').write('x')\n"
                "import os; os.system('echo hi')\n")
            scan(td)
            self.assertFalse(marker.exists())

    def test_git_archaeology(self):
        with tempfile.TemporaryDirectory() as td:
            def git(*a):
                subprocess.run(["git", "-C", td, *a], check=True,
                               capture_output=True)
            git("init", "-q")
            git("config", "user.email", "t@example.com")
            git("config", "user.name", "Tester")
            Path(td, "a.py").write_text("x = 1\n")
            git("add", "."); git("commit", "-qm", "one")
            Path(td, "a.py").write_text("x = 2\n")
            git("add", "."); git("commit", "-qm", "two")
            g = scan(td)["git"]
            self.assertEqual(g["commit_count"], 2)
            self.assertEqual(g["authors"][0]["name"], "Tester")
            self.assertEqual(g["hotspots"][0]["file"], "a.py")

    def test_missing_path_raises(self):
        with self.assertRaises(FileNotFoundError):
            scan("/nonexistent-legacyforge-path")


class GeneratorTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.s = scan(EXAMPLE)

    def test_docs_and_citations(self):
        with tempfile.TemporaryDirectory() as td:
            written = generate_docs(self.s, Path(td))
            names = {p.name for p in written}
            self.assertEqual(names, {"index.md", "architecture.md", "api.md",
                                     "database.md", "business-rules.md",
                                     "security.md", "unknowns.md"})
            api = Path(td, "api.md").read_text()
            self.assertIn("/products", api)
            self.assertRegex(api, r"app\.py:\d+")
            db = Path(td, "database.md").read_text()
            self.assertIn("erDiagram", db)
            self.assertIn("customers", db)
            arch = Path(td, "architecture.md").read_text()
            self.assertIn("```mermaid", arch)
            sec = Path(td, "security.md").read_text()
            self.assertIn("index.php:", sec)

    def test_docs_urdu(self):
        with tempfile.TemporaryDirectory() as td:
            generate_docs(self.s, Path(td), lang="ur")
            index = Path(td, "index.md").read_text()
            self.assertIn("Roman Urdu", index)
            self.assertIn("security findings", index)

    def test_tests_scaffold_import_safe(self):
        with tempfile.TemporaryDirectory() as td:
            written = generate_tests(self.s, Path(td))
            text = Path(td, "test_characterization.py").read_text()
            self.assertIn("TODO", text)
            self.assertIn("pytest.skip", text)
            self.assertIn("test_golden_list_products", text)
            self.assertNotIn("from app import", text)
            self.assertNotIn("import app", text)
            compile(text, "test_characterization.py", "exec")  # syntax only
            routes = Path(td, "test_routes_golden.py").read_text()
            self.assertIn("test_route_", routes)
            self.assertTrue(all(p.exists() for p in written))

    def test_plan_and_yaml(self):
        md, tasks = generate_plan(self.s)
        self.assertIn("Strangler", md)
        self.assertIn("ROI", md)
        self.assertIn("person-days", md)
        self.assertGreaterEqual(len(tasks), 4)
        for t in tasks:
            y = task_to_yaml(t)
            self.assertIn(f"id: {t['id']}", y)
            self.assertIn("acceptance_criteria:", y)
            self.assertIn("rollback:", y)
            self.assertNotIn("\t", y)

    def test_context_packs(self):
        with tempfile.TemporaryDirectory() as td:
            written = generate_context(self.s, Path(td))
            agents = Path(td, "AGENTS.md").read_text()
            self.assertIn("Risks", agents)
            self.assertIn("Unknowns", agents)
            self.assertTrue((Path(td) / "modules").is_dir())
            self.assertGreaterEqual(len(written), 3)


class CliTests(unittest.TestCase):
    def test_scan_human_exit_0(self):
        code, out, _ = run_cli(["scan", str(EXAMPLE)])
        self.assertEqual(code, 0)
        self.assertIn("Languages:", out)
        self.assertIn("Security findings:", out)

    def test_scan_json(self):
        code, out, _ = run_cli(["scan", str(EXAMPLE), "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["tool"], "legacyforge")
        self.assertTrue(data["routes"])

    def test_missing_path_exit_2(self):
        code, _, err = run_cli(["scan", "/nonexistent-legacyforge-path"])
        self.assertEqual(code, 2)
        self.assertIn("error", err)

    def test_no_args_exit_2(self):
        code, _, _ = run_cli([])
        self.assertEqual(code, 2)

    def test_version(self):
        code, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn(__version__, out)

    def test_docs_tests_context_plan_cli(self):
        with tempfile.TemporaryDirectory() as td:
            td = Path(td)
            code, _, _ = run_cli(["docs", str(EXAMPLE), "--out", str(td / "d"),
                                  "--lang", "ur"])
            self.assertEqual(code, 0)
            self.assertTrue((td / "d" / "index.md").exists())
            code, _, _ = run_cli(["tests", str(EXAMPLE), "--out", str(td / "t")])
            self.assertEqual(code, 0)
            self.assertTrue((td / "t" / "test_characterization.py").exists())
            code, _, _ = run_cli(["context", str(EXAMPLE), "--out", str(td / "c")])
            self.assertEqual(code, 0)
            self.assertTrue((td / "c" / "AGENTS.md").exists())
            code, _, _ = run_cli(["plan", str(EXAMPLE), "--out", str(td / "plan.md")])
            self.assertEqual(code, 0)
            self.assertTrue((td / "plan.md").exists())
            yamls = list((td / "tasks").glob("*.yaml"))
            self.assertGreaterEqual(len(yamls), 4)
            self.assertIn("acceptance_criteria", yamls[0].read_text())

    def test_plan_stdout(self):
        code, out, _ = run_cli(["plan", str(EXAMPLE)])
        self.assertEqual(code, 0)
        self.assertIn("atomic YAML", out)


if __name__ == "__main__":
    unittest.main()
