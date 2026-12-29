#!/usr/bin/env python3
"""Zero-dependency bridge from skill calls to the mekiki daemon or binary."""
from __future__ import annotations
import argparse, json, math, os, shutil, subprocess, sys, urllib.error, urllib.parse, urllib.request
from pathlib import Path

MAX_DAEMON_DEPTH = 128
MAX_DAEMON_BYTES = 16 * 1024 * 1024
DEFAULT_URL = "http://127.0.0.1:18790"
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}

def die(message: str, code: int = 1) -> None:
    print(message, file=sys.stderr)
    raise SystemExit(code)

def daemon_url() -> str:
    raw = os.environ.get("MEKIKI_DAEMON_URL", DEFAULT_URL).rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        die("invalid MEKIKI_DAEMON_URL")
    if os.environ.get("MEKIKI_ALLOW_REMOTE_DAEMON") != "1" and parsed.hostname not in LOCAL_HOSTS:
        die("daemon URL must be localhost")
    return raw

class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

def _decode_json(text):
    # Python's decoder recursion limit varies by interpreter and platform.
    depth = 0
    quoted = escaped = False
    for char in text:
        if escaped:
            escaped = False
        elif quoted and char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif not quoted and char in "[{":
            depth += 1
            if depth > MAX_DAEMON_DEPTH:
                raise ValueError("daemon JSON exceeds nesting limit")
        elif not quoted and char in "]}":
            depth -= 1
    return json.loads(text)

def _read_json(response):
    body = response.read(MAX_DAEMON_BYTES + 1)
    if len(body) > MAX_DAEMON_BYTES:
        raise ValueError("daemon response exceeds size limit")
    return _decode_json(body.decode("utf-8"))

def request(url: str, method: str = "GET", body: bytes | None = None, headers: dict[str, str] | None = None, timeout: float = 1.0):
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method)
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirectHandler())
    return opener.open(req, timeout=timeout)

def health(url: str) -> dict | None:
    try:
        with request(url + "/healthz") as response:
            data = _read_json(response)
            return data if isinstance(data, dict) else None
    except (OSError, urllib.error.URLError, ValueError, RecursionError):
        return None

def _is_windows() -> bool:
    return os.name == "nt"

def _token_path() -> Path:
    override = os.environ.get("MEKIKI_TOKEN_FILE")
    if override:
        return Path(override).expanduser()
    if sys.platform == "darwin":
        return Path("~/Library/Application Support/mekiki/daemon.token").expanduser()
    if _is_windows():
        appdata = os.environ.get("APPDATA")
        base = Path(appdata) if appdata else Path("~").expanduser() / "AppData" / "Roaming"
        return base / "mekiki" / "daemon.token"
    config_dir = os.environ.get("XDG_CONFIG_HOME") or "~/.config"
    return Path(config_dir).expanduser() / "mekiki" / "daemon.token"

def token() -> str | None:
    path = _token_path()
    try:
        value = Path(path).expanduser().read_text(encoding="utf-8").strip()
    except OSError:
        return None
    return value or None

def binary() -> str | None:
    root = Path(__file__).resolve().parents[3]
    exe = "mekiki.exe" if _is_windows() else "mekiki"
    choices = [
        os.environ.get("MEKIKI_BIN"),
        shutil.which("mekiki"),
        str(root / "target" / "release" / exe),
        str(root / "target" / "debug" / exe),
    ]
    return next((p for p in choices if p and Path(p).is_absolute() and Path(p).is_file()), None)

def _daemon_output(payload: object) -> int:
    if (not isinstance(payload, dict) or payload.get("jsonrpc") != "2.0"
            or type(payload.get("id")) is not int or payload["id"] != 1
            or ("error" in payload) == ("result" in payload)):
        print("invalid daemon JSON-RPC envelope", file=sys.stderr)
        return 1
    if "error" in payload:
        print("daemon JSON-RPC error:", json.dumps(payload["error"], ensure_ascii=False), file=sys.stderr)
        return 1
    result = payload["result"]
    if not isinstance(result, dict) or not isinstance(result.get("isError", False), bool):
        print("invalid daemon JSON-RPC result", file=sys.stderr)
        return 1
    if result.get("isError") is True:
        content = result.get("content")
        print(json.dumps(content if content is not None else result, ensure_ascii=False), file=sys.stderr)
        return 1
    if "structuredContent" in result:
        if not isinstance(result["structuredContent"], dict):
            print("invalid daemon structured content", file=sys.stderr)
            return 1
        print(json.dumps(result["structuredContent"], ensure_ascii=False))
        return 0
    content = result.get("content")
    if not isinstance(content, list) or not all(isinstance(item, dict) for item in content):
        print("invalid daemon result content", file=sys.stderr)
        return 1
    texts = [item.get("text") for item in content if isinstance(item.get("text"), str)]
    if len(texts) == 1:
        try:
            print(json.dumps(_decode_json(texts[0]), ensure_ascii=False))
        except json.JSONDecodeError:
            print(json.dumps(texts[0], ensure_ascii=False))
    else:
        print(json.dumps(content, ensure_ascii=False))
    return 0

def _daemon_timeout() -> float:
    raw = os.environ.get("MEKIKI_DAEMON_TIMEOUT")
    if not raw:
        return 30.0
    try:
        value = float(raw)
        return value if math.isfinite(value) and value > 0 else 30.0
    except ValueError:
        return 30.0

def call_daemon(url: str, method: str, arguments: dict) -> int:
    auth = token()
    if not auth:
        die("daemon is reachable but no daemon token was found")
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "oss_" + method, "arguments": arguments}}).encode()
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + auth}
    try:
        with request(url + "/mcp", "POST", payload, headers, _daemon_timeout()) as response:
            return _daemon_output(_read_json(response))
    except (OSError, urllib.error.URLError) as exc:
        die("daemon request failed: " + str(exc))
    except (ValueError, RecursionError) as exc:
        die("invalid daemon response: " + str(exc))

def _privacy(value: str) -> str:
    normalized = value.strip().lower()
    if normalized in {"selfhosted", "self_hosted"}:
        return "self-hosted"
    if normalized not in {"strict", "standard", "offline", "self-hosted"}:
        raise argparse.ArgumentTypeError("invalid privacy profile")
    return normalized

def _env_privacy() -> str | None:
    raw = os.environ.get("MEKIKI_PRIVACY")
    if raw is None or not raw.strip():
        return None
    try:
        return _privacy(raw)
    except argparse.ArgumentTypeError:
        die("invalid MEKIKI_PRIVACY")

def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS, help="request JSON output")
    parser.add_argument("--privacy", type=_privacy)

def make_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Bridge mekiki MCP or CLI")
    parser.add_argument("--json", action="store_true", help="request JSON output")
    sub = parser.add_subparsers(dest="command", required=True)
    discover = sub.add_parser("discover"); _add_common(discover)
    discover.add_argument("--query"); discover.add_argument("--language"); discover.add_argument("--profile"); discover.add_argument("--limit", type=int); discover.add_argument("values", nargs="*")
    compare = sub.add_parser("compare"); _add_common(compare)
    compare.add_argument("--repo", action="append", default=[]); compare.add_argument("--profile"); compare.add_argument("--html"); compare.add_argument("values", nargs="*")
    alternatives = sub.add_parser("alternatives"); _add_common(alternatives)
    alternatives.add_argument("--target"); alternatives.add_argument("--language"); alternatives.add_argument("--profile"); alternatives.add_argument("--limit", type=int); alternatives.add_argument("values", nargs="*")
    inspect = sub.add_parser("inspect"); _add_common(inspect)
    inspect.add_argument("--repo"); inspect.add_argument("--topic"); inspect.add_argument("--file", action="append", default=[]); inspect.add_argument("values", nargs="*")
    verify = sub.add_parser("verify"); _add_common(verify)
    verify.add_argument("--repo"); verify.add_argument("--ecosystem"); verify.add_argument("--package"); verify.add_argument("values", nargs="*")
    verify.add_argument("--pkg-version")
    verify.add_argument("--genre", choices=["oss", "paper", "model", "dataset", "advisory", "auto"])
    paper = sub.add_parser("paper")
    _add_common(paper)
    paper.add_argument("target")
    mode = paper.add_mutually_exclusive_group()
    mode.add_argument("--discover", action="store_true")
    mode.add_argument("--refs", action="store_true")
    mode.add_argument("--cites", action="store_true")
    paper.add_argument("--field")
    paper.add_argument("--limit", type=int)
    paper.add_argument("--text-file")
    mode.add_argument("--url")
    model = sub.add_parser("model")
    _add_common(model)
    model.add_argument("target")
    model.add_argument("--dataset", action="store_true")
    model.add_argument("--search", action="store_true")
    model.add_argument("--limit", type=int)
    advisory = sub.add_parser("advisory")
    _add_common(advisory)
    advisory.add_argument("target")
    scrutinize = sub.add_parser("scrutinize")
    _add_common(scrutinize)
    scrutinize.add_argument("target")
    scrutinize.add_argument("--kind", choices=["auto", "text", "code", "csv", "pdf", "xlsx", "jats", "image", "url"])
    scrutinize.add_argument("--profile", choices=["general", "paper", "supply-chain"])
    scrutinize.add_argument("--gencode")
    scrutinize.add_argument("--sarif")
    scrutinize.add_argument("--fail-on", choices=["low", "medium", "high", "critical"])
    audit = sub.add_parser("audit"); _add_common(audit)
    audit.add_argument("path", nargs="?"); audit.add_argument("--sarif"); audit.add_argument("--limit", type=int)
    health_parser = sub.add_parser("health")
    health_parser.add_argument("--json", action="store_true", default=argparse.SUPPRESS)
    return parser

def _arguments(args: argparse.Namespace) -> dict:
    if args.command == "discover":
        result = {"query": args.query or (args.values[0] if args.values else "")}
        for key in ("language", "profile", "limit"):
            if getattr(args, key, None) is not None: result[key] = getattr(args, key)
    elif args.command == "compare":
        result = {"repos": args.repo + args.values}
        if args.profile is not None: result["profile"] = args.profile
    elif args.command == "alternatives":
        result = {"target": args.target or (args.values[0] if args.values else "")}
        for key in ("language", "profile", "limit"):
            if getattr(args, key, None) is not None: result[key] = getattr(args, key)
    else:
        result = {}
        if args.command == "paper":
            result["target"] = args.target
            if args.discover:
                result["mode"] = "discover"
                if args.field is not None: result["field"] = args.field
                if args.limit is not None: result["limit"] = args.limit
            elif args.refs:
                result["mode"] = "refs"
                if args.limit is not None: result["limit"] = args.limit
            elif args.cites:
                result["mode"] = "cites"
                if args.limit is not None: result["limit"] = args.limit
            elif args.url is not None:
                result["url"] = args.url
        elif args.command == "model":
            if args.search:
                result.update(mode="search", query=args.target)
                if args.limit is not None: result["limit"] = args.limit
            else:
                result["id"] = args.target
            if args.dataset: result["kind"] = "dataset"
        elif args.command == "advisory":
            result["id"] = args.target
        elif args.command == "inspect":
            repo = args.repo or (args.values[0] if args.values else None)
            if repo is not None: result["repo"] = repo
            if args.topic is not None: result["topic"] = args.topic
            if args.file: result["file"] = args.file
        else:
            if args.repo is not None: result["repo"] = args.repo
            if args.package is not None: result["package"] = args.package
            if args.values:
                if args.package is None and args.repo is None:
                    result["target"] = args.values[0]
                elif args.repo is None:
                    result["repo"] = args.values[0]
                elif args.package is None:
                    result["target"] = args.values[0]
            if args.ecosystem is not None: result["ecosystem"] = args.ecosystem
            if args.pkg_version is not None: result["version"] = args.pkg_version
    privacy = args.privacy if args.privacy is not None else _env_privacy()
    if privacy is not None:
        result["privacy"] = privacy
    return result

def _cli_command(exe: str, args: argparse.Namespace) -> list[str]:
    command = [exe, args.command]
    positional = getattr(args, "values", [])
    if args.command in {"paper", "model", "advisory", "scrutinize"}:
        positional = [args.target]
    elif args.command == "audit" and args.path is not None:
        positional = [args.path]

    for key, value in vars(args).items():
        if key in {"command", "values", "path", "json"} or value is None:
            continue
        if key == "target" and args.command != "alternatives":
            continue
        flag = "--" + key.replace("_", "-")
        if isinstance(value, bool):
            if value:
                command.append(flag)
            continue
        for item in value if isinstance(value, list) else [value]:
            # Bind leading hyphens to the option that owns the value.
            if str(item).startswith("-"):
                command.append(f"{flag}={item}")
            else:
                command.extend([flag, str(item)])
    if args.json:
        command.append("--json")
    return [*command, "--", *positional]

def main() -> int:
    args = make_parser().parse_args()
    env_privacy = _env_privacy()
    if env_privacy is not None:
        os.environ["MEKIKI_PRIVACY"] = env_privacy
    url = daemon_url()
    if args.command == "health":
        data = health(url)
        if data is None: die("daemon unavailable")
        print(json.dumps(data, ensure_ascii=False)); return 0
    html_report = args.command == "compare" and getattr(args, "html", None) is not None
    cli_only = (
        html_report or args.command in {"audit", "scrutinize"}
        or (args.command == "paper" and args.text_file is not None)
        or (args.command == "verify" and (args.genre is not None or not args.ecosystem))
    )
    status = None if cli_only else health(url)
    if status is not None and not cli_only:
        if status.get("api_version") != 1: print("warning: daemon api_version is not 1; trying CLI fallback", file=sys.stderr)
        else:
            method = {"paper": "verify_paper", "model": "verify_model", "advisory": "verify_advisory"}.get(args.command, args.command)
            return call_daemon(url, method, _arguments(args))
    exe = binary()
    if not exe: die("daemon unavailable and mekiki binary was not found")
    try: return subprocess.run(_cli_command(exe, args), check=False).returncode
    except OSError as exc: die("could not execute mekiki: " + str(exc))

if __name__ == "__main__": raise SystemExit(main())
