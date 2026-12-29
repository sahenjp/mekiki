import contextlib
import http.server
import io
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parents[1]
BRIDGE = ROOT / "skills/mekiki/scripts/mekiki_bridge.py"
sys.path.insert(0, str(BRIDGE.parent))
import mekiki_bridge as bridge


class Handler(http.server.BaseHTTPRequestHandler):
    health_payload = {"api_version": 1, "status": "ok"}
    mcp_payload = {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"ok": True}}}
    request_headers = {}
    request_body = None

    def log_message(self, *_args):
        pass

    def do_GET(self):
        if self.path == "/healthz":
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps(self.health_payload).encode())
        else:
            self.send_error(404)

    def do_POST(self):
        Handler.request_headers = dict(self.headers)
        Handler.request_body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(json.dumps(self.mcp_payload).encode())


@contextlib.contextmanager
def server():
    httpd = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True); thread.start()
    try:
        yield httpd, f"http://127.0.0.1:{httpd.server_port}"
    finally:
        httpd.shutdown(); thread.join(); httpd.server_close()


def _make_fake_binary(directory: pathlib.Path) -> pathlib.Path:
    if os.name == "nt":
        helper = directory / "fake_mekiki.py"
        helper.write_text("import json, os, sys\nopen(os.environ['OUT'], 'w').write(json.dumps(sys.argv[1:]))\n")
        launcher = directory / "mekiki.cmd"
        launcher.write_text(f'@echo off\r\n"{sys.executable}" "{helper}" %*\r\n')
        return launcher
    script = directory / "mekiki"
    script.write_text("#!/usr/bin/env python3\nimport json, os, sys\njson.dump(sys.argv[1:], open(os.environ['OUT'], 'w'))\n")
    script.chmod(0o755)
    return script


class BridgeTests(unittest.TestCase):
    def test_binary_ignores_cwd_builds(self):
        with tempfile.TemporaryDirectory() as td, mock.patch.dict(os.environ, {}, clear=True), \
                mock.patch.object(bridge.shutil, "which", return_value=None):
            root = pathlib.Path(td)
            for profile in ("debug", "release"):
                directory = root / "target" / profile
                directory.mkdir(parents=True)
                (directory / ("mekiki.exe" if os.name == "nt" else "mekiki")).touch()
            with mock.patch.object(bridge, "__file__", str(root / "trusted/a/b/c/d.py")):
                previous = os.getcwd()
                try:
                    os.chdir(root)
                    self.assertIsNone(bridge.binary())
                finally:
                    os.chdir(previous)

    def test_daemon_bypasses_proxy_and_blocks_redirect(self):
        def redirect(handler):
            handler.send_response(302)
            handler.send_header("Location", "/leak")
            handler.end_headers()

        with server() as (_, url), mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1",
                                                               "no_proxy": ""}, clear=True), \
                mock.patch.object(bridge.urllib.request, "proxy_bypass", return_value=False):
            self.assertEqual(bridge.health(url), Handler.health_payload)
            with mock.patch.object(Handler, "do_POST", redirect), mock.patch.object(Handler, "do_GET") as get, \
                    self.assertRaises(bridge.urllib.error.HTTPError) as error:
                bridge.request(url + "/mcp", "POST", b"{}", {"Authorization": "Bearer test"})
            self.assertEqual(error.exception.code, 302)
            error.exception.close()
            get.assert_not_called()

    def test_invalid_privacy_before_transport(self):
        for value in ("ofline", "offine", "off\u200bline"):
            with mock.patch.dict(os.environ, {"MEKIKI_PRIVACY": value}), \
                    mock.patch.object(sys, "argv", ["bridge", "discover", "x"]), \
                    mock.patch.object(bridge, "health") as health, contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit):
                bridge.main()
            health.assert_not_called()

    def test_env_privacy_forwarded_to_daemon(self):
        cases = [
            ("offline", ["discover", "--query", "abc"], "oss_discover", {"query": "abc", "privacy": "offline"}),
            ("offline", ["verify", "serde", "--ecosystem", "crates"], "oss_verify",
             {"target": "serde", "ecosystem": "crates", "privacy": "offline"}),
            ("strict", ["compare", "--repo", "a/b", "c/d"], "oss_compare",
             {"repos": ["a/b", "c/d"], "privacy": "strict"}),
            ("selfhosted", ["alternatives", "--target", "a/b"], "oss_alternatives",
             {"target": "a/b", "privacy": "self-hosted"}),
            ("offline", ["discover", "--query", "abc", "--privacy", "strict"], "oss_discover",
             {"query": "abc", "privacy": "strict"}),
        ]
        with tempfile.TemporaryDirectory() as td, server() as (_, url):
            token_path = pathlib.Path(td) / "token"
            token_path.write_text("secret")
            for raw_privacy, argv, tool_name, expected_args in cases:
                with self.subTest(raw_privacy=raw_privacy, argv=argv):
                    env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_TOKEN_FILE=str(token_path),
                               MEKIKI_PRIVACY=raw_privacy)
                    result = subprocess.run([sys.executable, str(BRIDGE), *argv], env=env,
                                            capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(Handler.request_body)["params"],
                                     {"name": tool_name, "arguments": expected_args})

    def test_blank_env_privacy_accepted_as_default(self):
        with tempfile.TemporaryDirectory() as td, server() as (_, url):
            token_path = pathlib.Path(td) / "token"
            token_path.write_text("secret")
            for raw_privacy in ("", "   "):
                with self.subTest(raw_privacy=raw_privacy):
                    env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_TOKEN_FILE=str(token_path),
                               MEKIKI_PRIVACY=raw_privacy)
                    result = subprocess.run([sys.executable, str(BRIDGE), "discover", "--query", "abc"],
                                            env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(Handler.request_body)["params"],
                                     {"name": "oss_discover", "arguments": {"query": "abc"}})

    def test_response_limit(self):
        with mock.patch.object(bridge, "MAX_DAEMON_BYTES", 2):
            self.assertEqual(bridge._read_json(io.BytesIO(b"{}")), {})
            with self.assertRaisesRegex(ValueError, "size limit"):
                bridge._read_json(io.BytesIO(b"{} "))

    def test_deep_daemon_json_is_rejected(self):
        literal = '"[{' * 5000
        self.assertEqual(bridge._decode_json(json.dumps(literal)), literal)
        nested = b"[" * 5000 + b"]" * 5000
        with mock.patch.object(bridge, "request", return_value=io.BytesIO(nested)), \
                mock.patch.object(bridge, "token", return_value="token"), \
                contextlib.redirect_stderr(io.StringIO()) as err, self.assertRaises(SystemExit):
            bridge.call_daemon(bridge.DEFAULT_URL, "discover", {})
        self.assertIn("invalid daemon response", err.getvalue())

    def test_invalid_envelopes(self):
        for payload in ({}, {"result": None}, [], None, {"jsonrpc": "2.0", "id": 1, "result": None},
                        {"jsonrpc": "2.0", "id": 1, "result": {}},
                        {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": None}},
                        {"jsonrpc": "2.0", "id": 2, "result": {"content": []}}):
            with self.subTest(payload=payload), contextlib.redirect_stderr(io.StringIO()) as err:
                self.assertNotEqual(bridge._daemon_output(payload), 0)
                self.assertIn("invalid daemon", err.getvalue())

    def test_positional_flags_are_data(self):
        parser = bridge.make_parser()
        for command in ("discover", "alternatives", "compare", "verify", "inspect", "paper",
                        "model", "advisory", "scrutinize", "audit"):
            args = parser.parse_args([command, "--json", "--", "--privacy=standard"])
            self.assertEqual(bridge._cli_command("mekiki", args),
                             ["mekiki", command, "--json", "--", "--privacy=standard"])

    def test_auto_verify_skips_daemon(self):
        with mock.patch.object(sys, "argv", ["bridge", "verify", "10.1234/example"]), \
                mock.patch.object(bridge, "health") as health, \
                mock.patch.object(bridge, "binary", return_value="mekiki"), \
                mock.patch.object(subprocess, "run") as run:
            bridge.main()
            health.assert_not_called()
            run.assert_called_once_with(["mekiki", "verify", "--", "10.1234/example"], check=False)

    def test_conflicting_paper_modes(self):
        for flags in (["--refs", "--cites"], ["--discover", "--url", "https://example.org"]):
            with mock.patch.object(sys, "argv", ["bridge", "paper", "x", *flags]), \
                    mock.patch.object(bridge, "health") as health, contextlib.redirect_stderr(io.StringIO()), \
                    self.assertRaises(SystemExit) as error:
                bridge.main()
            self.assertEqual(error.exception.code, 2)
            health.assert_not_called()

    def test_scrutinize_options(self):
        for kind, profile in (("jats", "paper"), ("image", "supply-chain")):
            options = ["--kind", kind, "--profile", profile, "--gencode", "reference"]
            args = bridge.make_parser().parse_args(["scrutinize", "file", *options])
            self.assertEqual(bridge._cli_command("mekiki", args),
                             ["mekiki", "scrutinize", *options, "--", "file"])

    def test_token_path_follows_platform_defaults(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            env = {
                "HOME": str(root),
                "USERPROFILE": str(root),
                "APPDATA": str(root / "AppData" / "Roaming"),
                "XDG_CONFIG_HOME": str(root / "xdg"),
            }
            with mock.patch.dict(os.environ, env, clear=False):
                with mock.patch.object(bridge.sys, "platform", "darwin"), mock.patch.object(bridge, "_is_windows", return_value=False):
                    self.assertEqual(bridge._token_path(), root / "Library/Application Support/mekiki/daemon.token")
                with mock.patch.object(bridge.sys, "platform", "linux"), mock.patch.object(bridge, "_is_windows", return_value=False):
                    self.assertEqual(bridge._token_path(), root / "xdg/mekiki/daemon.token")
                with mock.patch.object(bridge.sys, "platform", "win32"), mock.patch.object(bridge, "_is_windows", return_value=True):
                    self.assertEqual(bridge._token_path(), root / "AppData" / "Roaming" / "mekiki" / "daemon.token")
            override = root / "custom.token"
            with mock.patch.dict(os.environ, {"MEKIKI_TOKEN_FILE": str(override)}, clear=False):
                self.assertEqual(bridge._token_path(), override)

    def test_daemon_url_rejects_remote_unless_opted_in(self):
        with mock.patch.dict(os.environ, {"MEKIKI_DAEMON_URL": "http://example.com:1"}, clear=False):
            with self.assertRaises(SystemExit): bridge.daemon_url()
        with mock.patch.dict(os.environ, {"MEKIKI_DAEMON_URL": "http://example.com:1", "MEKIKI_ALLOW_REMOTE_DAEMON": "1"}, clear=False):
            self.assertEqual(bridge.daemon_url(), "http://example.com:1")

    def test_health(self):
        with server() as (_httpd, url):
            env = dict(os.environ, MEKIKI_DAEMON_URL=url)
            result = subprocess.run([sys.executable, str(BRIDGE), "health"], env=env, text=True, capture_output=True)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(json.loads(result.stdout), Handler.health_payload)

    def test_discover_daemon_auth_payload_and_error(self):
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as token_file:
            token_file.write("secret")
            token_path = token_file.name
        try:
            with server() as (_httpd, url):
                env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_TOKEN_FILE=token_path)
                result = subprocess.run([sys.executable, str(BRIDGE), "discover", "--query", "abc", "--language", "Rust", "--json"], env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0)
                self.assertEqual(json.loads(result.stdout), {"ok": True})
                self.assertEqual(Handler.request_headers.get("Authorization"), "Bearer secret")
                payload = json.loads(Handler.request_body)
                self.assertEqual(payload["params"]["name"], "oss_discover")
                self.assertEqual(payload["params"]["arguments"], {"query": "abc", "language": "Rust"})
                Handler.mcp_payload = {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": [{"text": "bad"}]}}
                failed = subprocess.run([sys.executable, str(BRIDGE), "discover", "abc"], env=env, text=True, capture_output=True)
                self.assertNotEqual(failed.returncode, 0)
        finally:
            os.unlink(token_path)
            Handler.mcp_payload = {"jsonrpc": "2.0", "id": 1, "result": {"structuredContent": {"ok": True}}}

    def test_api_version_falls_back_to_env_binary(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "args.json"
            script = _make_fake_binary(pathlib.Path(td))
            with server() as (_httpd, url):
                Handler.health_payload = {"api_version": 2}
                env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_BIN=str(script), OUT=str(out))
                result = subprocess.run([sys.executable, str(BRIDGE), "discover", "--query", "x", "--json"], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0)
            self.assertEqual(json.loads(out.read_text()), ["discover", "--query", "x", "--json", "--"])
            Handler.health_payload = {"api_version": 1, "status": "ok"}

    def test_verify_daemon_positional_package_uses_target(self):
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as token_file:
            token_file.write("secret")
            token_path = token_file.name
        try:
            with server() as (_httpd, url):
                env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_TOKEN_FILE=token_path)
                result = subprocess.run([sys.executable, str(BRIDGE), "verify", "serde", "--ecosystem", "crates", "--json"], env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                payload = json.loads(Handler.request_body)
                self.assertEqual(payload["params"]["name"], "oss_verify")
                self.assertEqual(payload["params"]["arguments"], {"target": "serde", "ecosystem": "crates"})
        finally:
            os.unlink(token_path)

    def test_alternatives_daemon_payload(self):
        with tempfile.NamedTemporaryFile(mode="w", delete=False) as token_file:
            token_file.write("secret")
            token_path = token_file.name
        try:
            with server() as (_httpd, url):
                env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_TOKEN_FILE=token_path)
                result = subprocess.run([sys.executable, str(BRIDGE), "alternatives", "--target", "owner/repo", "--language", "Rust", "--limit", "5", "--json"], env=env, text=True, capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(result.stdout), {"ok": True})
                payload = json.loads(Handler.request_body)
                self.assertEqual(payload["params"]["name"], "oss_alternatives")
                self.assertEqual(payload["params"]["arguments"], {"target": "owner/repo", "language": "Rust", "limit": 5})
        finally:
            os.unlink(token_path)

    def test_compare_html_routes_to_cli_despite_daemon(self):
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "args.json"
            script = _make_fake_binary(pathlib.Path(td))
            report = str(pathlib.Path(td) / "report.html")
            with server() as (_httpd, url):
                Handler.health_payload = {"api_version": 1, "status": "ok"}
                env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_BIN=str(script), OUT=str(out))
                result = subprocess.run([sys.executable, str(BRIDGE), "compare", "--repo", "a/b", "--html", report, "--json"], env=env, text=True, capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(out.read_text()), ["compare", "--repo", "a/b", "--html", report, "--json", "--"])

    def test_scrutiny_daemon_calls(self):
        cases = [
            (["paper", "10.1234/abc", "--url", "https://example.org"], "oss_verify_paper",
             {"target": "10.1234/abc", "url": "https://example.org"}),
            (["paper", "signal", "--discover", "--field", "biology", "--limit", "3"], "oss_verify_paper",
             {"target": "signal", "mode": "discover", "field": "biology", "limit": 3}),
            (["model", "org/test", "--dataset"], "oss_verify_model", {"id": "org/test", "kind": "dataset"}),
            (["model", "speech", "--search", "--limit", "4"], "oss_verify_model",
             {"query": "speech", "mode": "search", "limit": 4}),
            (["advisory", "CVE-2024-1234", "--privacy", "offline"], "oss_verify_advisory",
             {"id": "CVE-2024-1234", "privacy": "offline"}),
            (["verify", "abc", "--ecosystem", "npm", "--pkg-version", "1.2.3"], "oss_verify",
             {"target": "abc", "ecosystem": "npm", "version": "1.2.3"}),
        ]
        with tempfile.TemporaryDirectory() as td, server() as (_, url):
            token = pathlib.Path(td) / "token"
            token.write_text("secret")
            env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_TOKEN_FILE=str(token))
            for argv, name, args in cases:
                with self.subTest(argv=argv):
                    result = subprocess.run([sys.executable, str(BRIDGE), *argv], env=env, capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(Handler.request_body)["params"], {"name": name, "arguments": args})

    def test_local_scrutiny_never_calls_daemon(self):
        for argv in (["scrutinize", "data.csv", "--kind", "csv", "--sarif", "out.sarif", "--fail-on", "medium"],
                     ["paper", "10.1234/abc", "--privacy", "offline", "--text-file", "draft.txt"]):
            with mock.patch.object(sys, "argv", ["bridge", *argv]), mock.patch.object(bridge, "health") as health, \
                    mock.patch.object(bridge, "binary", return_value="mekiki"), mock.patch.object(subprocess, "run") as run:
                run.return_value.returncode = 2
                self.assertEqual(bridge.main(), 2)
                health.assert_not_called()
                run.assert_called_once_with(["mekiki", argv[0], *argv[2:], "--", argv[1]], check=False)

    def test_cli_argument_forwarding(self):
        cases = [
            (["paper", "topic", "--discover", "--limit", "4"], ["paper", "--discover", "--limit", "4", "--", "topic"]),
            (["model", "org/item", "--dataset"], ["model", "--dataset", "--", "org/item"]),
            (["advisory", "GO-2024-1234"], ["advisory", "--", "GO-2024-1234"]),
            (["discover", "--language", "Rust", "q"], ["discover", "--language", "Rust", "--", "q"]),
            (["compare", "--repo", "a/b", "c/d", "--profile", "fast"], ["compare", "--repo", "a/b", "--profile", "fast", "--", "c/d"]),
            (["compare", "--repo", "a/b", "--html", "report.html"], ["compare", "--repo", "a/b", "--html", "report.html", "--"]),
            (["alternatives", "--target", "a/b", "--language", "Rust", "--limit", "5"], ["alternatives", "--target", "a/b", "--language", "Rust", "--limit", "5", "--"]),
            (["alternatives", "a/b", "--profile", "fast"], ["alternatives", "--profile", "fast", "--", "a/b"]),
            (["inspect", "--repo", "a/b", "--topic", "x", "--file", "a", "--file", "b"], ["inspect", "--repo", "a/b", "--topic", "x", "--file", "a", "--file", "b", "--"]),
            (["verify", "a/b", "--ecosystem", "cargo", "--package", "pkg"], ["verify", "--ecosystem", "cargo", "--package", "pkg", "--", "a/b"]),
        ]
        with tempfile.TemporaryDirectory() as td:
            out = pathlib.Path(td) / "args.json"; script = _make_fake_binary(pathlib.Path(td))
            env = dict(os.environ, MEKIKI_BIN=str(script), OUT=str(out), MEKIKI_DAEMON_URL="http://127.0.0.1:1")
            for argv, expected in cases:
                result = subprocess.run([sys.executable, str(BRIDGE), *argv], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(out.read_text()), expected)


class BridgeAuditTests(unittest.TestCase):
    def test_audit_routes_to_cli_despite_daemon_and_forwards_path_options(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            out = root / "args.json"
            script = _make_fake_binary(root)
            manifest = root / "requirements.txt"
            manifest.write_text("requests==2.31.0\n")
            sarif = root / "audit.sarif"
            with server() as (_httpd, url):
                env = dict(os.environ, MEKIKI_DAEMON_URL=url, MEKIKI_BIN=str(script), OUT=str(out))
                result = subprocess.run(
                    [sys.executable, str(BRIDGE), "audit", str(manifest), "--sarif", str(sarif), "--limit", "7", "--privacy", "offline", "--json"],
                    env=env,
                    text=True,
                    capture_output=True,
                )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(
                json.loads(out.read_text()),
                ["audit", "--privacy", "offline", "--sarif", str(sarif), "--limit", "7", "--json", "--", str(manifest)],
            )

    def test_audit_cli_argument_forwarding_without_sarif(self):
        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            out = root / "args.json"
            script = _make_fake_binary(root)
            env = dict(os.environ, MEKIKI_BIN=str(script), OUT=str(out), MEKIKI_DAEMON_URL="http://127.0.0.1:1")
            result = subprocess.run(
                [sys.executable, str(BRIDGE), "audit", "Cargo.lock", "--limit", "3"],
                env=env,
                text=True,
                capture_output=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(out.read_text()), ["audit", "--limit", "3", "--", "Cargo.lock"])


DICT_SCRIPT = ROOT / "scripts/update_typosquat_dicts.py"
FORMULA_SCRIPT = ROOT / "scripts/render_homebrew_formula.py"
sys.path.insert(0, str(DICT_SCRIPT.parent))
import render_homebrew_formula as formula
import update_typosquat_dicts as dicts


def _run(script, *args):
    return subprocess.run([sys.executable, str(script), *map(str, args)], text=True, capture_output=True)


def _dictionary_source(npm_body='    "react",\n'):
    arrays = [
        f"const {name}: &[&str] = &[\n" + (npm_body if eco == "npm" else '    "sample",\n') + "];\n"
        for eco, name in dicts.ARRAYS.items()
    ]
    return "\n".join(arrays)


class TyposquatDictionaryTests(unittest.TestCase):
    def test_check_passes_on_repository_source(self):
        result = _run(DICT_SCRIPT, "--check")
        self.assertEqual(result.returncode, 0, result.stderr)
        for ecosystem in dicts.ARRAYS:
            self.assertRegex(result.stdout, rf"(?m)^{ecosystem}: [1-9]\d*$")

    def test_check_rejects_hygiene_errors(self):
        cases = {
            '    "react",\n    "React",\n': "duplicate",
            '    "react ",\n': "whitespace",
            '    "",\n': "empty entry",
        }
        with tempfile.TemporaryDirectory() as td:
            source = pathlib.Path(td) / "typosquat.rs"
            for body, message in cases.items():
                source.write_text(_dictionary_source(body), encoding="utf-8")
                result = _run(DICT_SCRIPT, "--check", "--source", source)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn(message, result.stderr)

    def test_update_merges_without_removing_and_supports_dry_run(self):
        with tempfile.TemporaryDirectory() as td:
            source = pathlib.Path(td) / "typosquat.rs"
            original = _dictionary_source('    "react"\n')
            source.write_text(original, encoding="utf-8")
            upstream = ["React", "vue", "vue", 'bad",\n"name']
            fetchers = {"npm": lambda _limit: ["vue" if n == "React" else n for n in upstream]}
            with mock.patch.dict(dicts.FETCHERS, fetchers), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(dicts.main(["--update", "--ecosystems", "npm", "--source", str(source), "--dry-run"]), 0)
                self.assertEqual(source.read_text(encoding="utf-8"), original)
                self.assertEqual(dicts.main(["--update", "--ecosystems", "npm", "--source", str(source)]), 0)
            merged = dicts.parse_source(source.read_text(encoding="utf-8"))
            self.assertEqual(merged["npm"], ["react", "vue"])
            self.assertEqual(merged["pypi"], ["sample"])


class HomebrewFormulaTests(unittest.TestCase):
    VERSION = "1.2.3"

    def _checksums(self):
        return "".join(
            f"{str(index) * 64}  mekiki-v{self.VERSION}-{target}.tar.gz\n"
            for index, target in enumerate(formula.TARGETS.values(), 1)
        )

    def test_render_leaves_no_placeholders(self):
        with tempfile.TemporaryDirectory() as td:
            sums = pathlib.Path(td) / "SHA256SUMS.txt"
            sums.write_text(self._checksums(), encoding="utf-8")
            output = pathlib.Path(td) / "Formula" / "mekiki.rb"
            result = _run(FORMULA_SCRIPT, "--version", f"v{self.VERSION}", sums, "--output", output)
            self.assertEqual(result.returncode, 0, result.stderr)
            rendered = output.read_text(encoding="utf-8")
        self.assertNotRegex(rendered, r"\{\{|\}\}")
        self.assertIn(f'version "{self.VERSION}"', rendered)
        for digit in "123":
            self.assertIn(f'sha256 "{digit * 64}"', rendered)

    def test_render_rejects_missing_or_invalid_checksums(self):
        complete = self._checksums()
        with tempfile.TemporaryDirectory() as td:
            sums = pathlib.Path(td) / "SHA256SUMS.txt"
            for text in (complete.split("\n", 1)[1], complete.replace("1" * 64, "1" * 63)):
                sums.write_text(text, encoding="utf-8")
                result = _run(FORMULA_SCRIPT, "--version", self.VERSION, sums)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(result.stdout, "")


if __name__ == "__main__": unittest.main()
