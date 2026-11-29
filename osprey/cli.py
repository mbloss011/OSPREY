"""osprey CLI: doctor, enroll-check, scan helpers, audit verify, serve, xdp-monitor.
v0.3: every user-facing error is a clean message + exit code 2, never a
traceback for bad input. Charter/JSON/file errors are caught here.
"""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from . import __version__
from .charter import Charter
from .config import Config
from .audit import AuditLedger
from .errors import CharterError, OspreyError, ValidationError
from .tools import webshield, uploads, auth_spray

def _load_json_file(path: str):
    try:
        return json.loads(Path(path).read_text())
    except FileNotFoundError:
        raise OspreyError(f"file not found: {path}")
    except json.JSONDecodeError as e:
        raise OspreyError(f"not valid JSON: {path}: {e}")

def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="osprey")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor")
    c = sub.add_parser("charter-check"); c.add_argument("url"); c.add_argument("--charter", required=True)
    s = sub.add_parser("headers"); s.add_argument("--json", required=True)
    w = sub.add_parser("webshell-scan"); w.add_argument("text")
    a = sub.add_parser("audit-verify"); a.add_argument("--file", required=True)
    u = sub.add_parser("upload-check"); u.add_argument("filename"); u.add_argument("--size", type=int, default=0)
    s = sub.add_parser("spray-check"); s.add_argument("--json", required=True)
    sv = sub.add_parser("serve"); sv.add_argument("--charter")
    x = sub.add_parser("xdp-monitor")
    x.add_argument("--window", type=int, default=60)
    x.add_argument("--syn-threshold", type=int, default=100)
    x.add_argument("--port-scan-threshold", type=int, default=20)
    args = p.parse_args(argv)
    try:
        if args.cmd == "doctor":
            cfg = Config(); errs = cfg.validate()
            print(f"osprey {__version__} | mock_llm={cfg.mock_llm} | bind={cfg.bind_host}:{cfg.bind_port} (loopback) | models big={cfg.big_model} small={cfg.small_model}")
            if errs:
                print("config invalid:", "; ".join(errs)); return 2
            return 0
        if args.cmd == "charter-check":
            ch = Charter.from_file(args.charter); errs = ch.validate()
            if errs: print("charter invalid:", "; ".join(errs)); return 2
            for warn in ch.warnings(): print("warning:", warn)
            print(json.dumps({"url": args.url, "enrolled": ch.is_enrolled_url(args.url)})); return 0
        if args.cmd == "headers":
            try: data = json.loads(args.json)
            except json.JSONDecodeError as e: print(f"invalid JSON: {e}"); return 2
            if not isinstance(data, dict): print("headers JSON must be an object"); return 2
            print(json.dumps(webshield.check_headers(data), indent=2)); return 0
        if args.cmd == "webshell-scan":
            print(json.dumps({"matches": webshield.scan_text_for_webshell(args.text)})); return 0
        if args.cmd == "upload-check":
            print(json.dumps(uploads.validate_upload(args.filename, args.size))); return 0
        if args.cmd == "spray-check":
            data = _load_json_file(args.json)
            if not isinstance(data, list): print("spray-check file must be a JSON list of events"); return 2
            print(json.dumps(auth_spray.detect_spray(data))); return 0
        if args.cmd == "audit-verify":
            print(json.dumps({"valid": AuditLedger(args.file).verify()})); return 0
        if args.cmd == "serve":
            from .server import serve
            charter = Charter.from_file(args.charter) if args.charter else None
            print(f"osprey {__version__} serving on 127.0.0.1:{Config().bind_port} (loopback only)")
            serve(Config(), charter); return 0
        if args.cmd == "xdp-monitor":
            from .tools.xdp_monitor import run_stdin_monitor
            return run_stdin_monitor(window_s=args.window, syn_threshold=args.syn_threshold,
                                     port_scan_threshold=args.port_scan_threshold)
    except (CharterError, ValidationError, OspreyError) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    return 2

if __name__ == "__main__":
    sys.exit(main())
