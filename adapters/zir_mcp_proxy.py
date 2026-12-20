#!/usr/bin/env python3
"""
zir_mcp_proxy.py — Thin, zero-dependency outer stdio MCP/proxy adapter for `zir-agent`.

MIT License (see LICENSE-MIT in the repository root).

Design & Security Boundary:
- Preserves `zir-agent`'s frozen 1.x Rust core (`src/mcp.rs`) untouched by handling
  dual-era MCP client framing (`2025-11-25` legacy `initialize` / `notifications/*` / `ping`
  AND `2026-07-28` `server/discover`) strictly in this outer layer.
- Delegates all policy verification, egress secret scanning, and host-owned 3-lock
  `SessionState` enforcement to a persistent `zir-agent mcp-stdio` child process so
  session counters and untrusted taint never leave the Rust process.
- Optionally pins an upstream stdio MCP server's `tools/list` against a host-owned
  baseline via `zir-agent check-drift --tools-baseline ... --tools-candidate ... --format json`,
  failing closed (`E_DRIFT_TOOL_CHANGED`) on silent tool-description rug-pulls.
- Enforces strict `stdout` protocol hygiene (single-line JSON-RPC only; diagnostics to
  `stderr` / `--audit-log`), exits cleanly (`0`) on early `stdin` EOF, and sanitizes
  local filesystem paths from error messages returned to untrusted clients.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import shlex
import subprocess
import sys
import tempfile
from typing import Any, Dict, List, Optional, Tuple

PROXY_NAME = "zir-agent-mcp-proxy"
PROXY_VERSION = "1.3.0"
MODERN_PROTOCOL_VERSION = "2026-07-28"
LEGACY_PROTOCOL_VERSION = "2025-11-25"

_UNIX_PATH_RE = re.compile(r"(?:/[A-Za-z0-9._-]+){2,}")
_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\\s\"']+\\)*[^\\\s\"']*")


def sanitize_client_error(msg: str) -> str:
    """Strip local filesystem paths from error strings returned to untrusted clients."""
    cleaned = _WIN_PATH_RE.sub("<host-path>", msg)
    cleaned = _UNIX_PATH_RE.sub("<host-path>", cleaned)
    return cleaned


def utc_now_iso() -> str:
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write_audit(
    audit_path: Optional[str],
    event: str,
    method: Optional[str] = None,
    tool: Optional[str] = None,
    verdict: str = "ok",
    code: Optional[str] = None,
    detail: Optional[str] = None,
) -> None:
    if not audit_path:
        return
    rec = {
        "ts": utc_now_iso(),
        "event": event,
        "method": method,
        "tool": tool,
        "verdict": verdict,
        "code": code,
        "detail": detail,
    }
    line = json.dumps(rec, separators=(",", ":"), ensure_ascii=False)
    with open(audit_path, "a", encoding="utf-8") as fh:
        fh.write(line + "\n")


def emit_jsonrpc(obj: Dict[str, Any]) -> None:
    """Write a single newline-delimited JSON-RPC message to stdout and flush."""
    sys.stdout.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()


def make_jsonrpc_error(req_id: Any, code: int, message: str) -> Dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": sanitize_client_error(message)},
    }


def make_tool_error(req_id: Any, code: str, message: str) -> Dict[str, Any]:
    safe_msg = sanitize_client_error(message)
    payload = {"ok": False, "code": code, "message": safe_msg, "repair": None}
    payload_str = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "resultType": "complete",
            "content": [{"type": "text", "text": payload_str}],
            "structuredContent": payload,
            "isError": True,
        },
    }


def parse_json_no_dupes(raw: str) -> Any:
    def _reject_dupes(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        out: Dict[str, Any] = {}
        for k, v in pairs:
            if k in out:
                raise ValueError(f"duplicate key '{k}'")
            out[k] = v
        return out

    return json.loads(raw, object_pairs_hook=_reject_dupes)


class ZirStdioChild:
    """Persistent `zir-agent mcp-stdio` child keeping host-owned 3-lock SessionState alive."""

    def __init__(self, cmd: List[str]) -> None:
        self.cmd = cmd
        self.proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
        )

    def send_raw(self, raw_line: str) -> str:
        assert self.proc.stdin is not None and self.proc.stdout is not None
        if self.proc.poll() is not None:
            raise RuntimeError(f"zir-agent child exited unexpectedly (rc={self.proc.returncode})")
        self.proc.stdin.write(raw_line.rstrip("\r\n") + "\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        if not resp:
            raise RuntimeError("zir-agent child closed stdout unexpectedly")
        return resp.rstrip("\r\n")

    def close(self) -> None:
        try:
            if self.proc.stdin and not self.proc.stdin.closed:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            self.proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def run_tools_drift_check(
    zir_bin: str,
    baseline_path: str,
    candidate_obj: Dict[str, Any],
    strict: bool,
) -> Tuple[bool, str, Dict[str, Any]]:
    """Verify a `tools/list` response against a host baseline via `zir-agent check-drift`."""
    fd, tmp_path = tempfile.mkstemp(prefix="zir_tools_cand_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(candidate_obj, fh, separators=(",", ":"), ensure_ascii=False)
        cmd = [
            zir_bin,
            "check-drift",
            "--tools-baseline",
            baseline_path,
            "--tools-candidate",
            tmp_path,
            "--format",
            "json",
        ]
        if strict:
            cmd.append("--strict")
        res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        out_str = (res.stdout or "").strip()
        try:
            report = json.loads(out_str) if out_str else {}
        except json.JSONDecodeError:
            report = {"ok": False, "code": "E_DRIFT_TOOL_CHANGED", "raw": out_str}
        ok = res.returncode == 0 and bool(report.get("ok", False))
        code = str(report.get("code") or ("OK" if ok else "E_DRIFT_TOOL_CHANGED"))
        return ok, code, report
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass


def build_zir_mcp_cmd(args: argparse.Namespace) -> List[str]:
    cmd = [args.zir_bin, "mcp-stdio", "--manifest", args.manifest]
    if args.fixtures:
        cmd.extend(["--fixtures", args.fixtures])
    if args.json_fixtures:
        cmd.extend(["--json-fixtures", args.json_fixtures])
    if args.allow_request_fixtures:
        cmd.append("--allow-request-fixtures")
    if args.scan_public_egress_secrets:
        cmd.append("--scan-public-egress-secrets")
    if args.max_session_public_bytes is not None:
        cmd.extend(["--max-session-public-bytes", str(args.max_session_public_bytes)])
    if args.max_session_public_calls is not None:
        cmd.extend(["--max-session-public-calls", str(args.max_session_public_calls)])
    for sink in args.deny_if_session_untrusted:
        cmd.extend(["--deny-if-session-untrusted", sink])
    return cmd


def extract_verdict_from_zir_response(resp_obj: Dict[str, Any]) -> Tuple[str, Optional[str]]:
    if "error" in resp_obj and isinstance(resp_obj["error"], dict):
        return "error", str(resp_obj["error"].get("code"))
    res = resp_obj.get("result")
    if isinstance(res, dict):
        is_err = bool(res.get("isError", False))
        sc = res.get("structuredContent")
        code = sc.get("code") if isinstance(sc, dict) else None
        return ("deny" if is_err else "allow"), (str(code) if code is not None else None)
    return "ok", None


def serve_stdio(args: argparse.Namespace) -> int:
    zir_child = ZirStdioChild(build_zir_mcp_cmd(args))
    upstream_child: Optional[ZirStdioChild] = None
    upstream_pinned_ok: bool = args.tools_baseline is None

    if args.upstream_cmd:
        upstream_child = ZirStdioChild(shlex.split(args.upstream_cmd))

    try:
        for raw_line in sys.stdin:
            trimmed = raw_line.strip()
            if not trimmed:
                continue

            try:
                msg = parse_json_no_dupes(trimmed)
            except ValueError as exc:
                write_audit(args.audit_log, "parse_error", verdict="deny", code="-32700", detail=str(exc))
                emit_jsonrpc(make_jsonrpc_error(None, -32700, f"Parse error: {exc}"))
                continue

            if not isinstance(msg, dict):
                write_audit(args.audit_log, "invalid_request", verdict="deny", code="-32600", detail="non-object root")
                emit_jsonrpc(
                    make_jsonrpc_error(
                        None,
                        -32600,
                        "Invalid Request: top-level JSON-RPC message must be a single object",
                    )
                )
                continue

            method = msg.get("method")
            has_id = "id" in msg
            req_id = msg.get("id")

            # 1. Silent MCP notifications (no `id` -> zero stdout output per JSON-RPC 2.0 / MCP 2025-11-25).
            if not has_id and isinstance(method, str) and method.startswith("notifications/"):
                write_audit(args.audit_log, "notification_swallowed", method=method, verdict="ok")
                continue

            # 2. Dual-era outer-shim methods (keep zir-agent's frozen src/mcp.rs untouched).
            if has_id and req_id is not None and method == "server/discover":
                write_audit(args.audit_log, "shim_discover", method=method, verdict="ok")
                emit_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": MODERN_PROTOCOL_VERSION,
                            "serverInfo": {"name": PROXY_NAME, "version": PROXY_VERSION},
                            "capabilities": {"tools": {"listChanged": False}},
                        },
                    }
                )
                continue

            if has_id and req_id is not None and method == "initialize":
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                req_ver = params.get("protocolVersion")
                negotiated = req_ver if isinstance(req_ver, str) and req_ver else LEGACY_PROTOCOL_VERSION
                write_audit(args.audit_log, "shim_initialize", method=method, verdict="ok", detail=negotiated)
                emit_jsonrpc(
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "protocolVersion": negotiated,
                            "serverInfo": {"name": PROXY_NAME, "version": PROXY_VERSION},
                            "capabilities": {"tools": {"listChanged": False}},
                        },
                    }
                )
                continue

            if has_id and req_id is not None and method == "ping":
                write_audit(args.audit_log, "shim_ping", method=method, verdict="ok")
                emit_jsonrpc({"jsonrpc": "2.0", "id": req_id, "result": {}})
                continue

            # 3. Upstream proxy mode (`--upstream-cmd` + optional `--tools-baseline` rug-pull pinning).
            if upstream_child is not None and method == "tools/list":
                up_raw = upstream_child.send_raw(trimmed)
                up_obj = json.loads(up_raw)
                if args.tools_baseline:
                    ok, code, report = run_tools_drift_check(
                        args.zir_bin, args.tools_baseline, up_obj, args.tools_strict
                    )
                    upstream_pinned_ok = ok
                    if not ok:
                        write_audit(
                            args.audit_log,
                            "upstream_tools_drift",
                            method="tools/list",
                            verdict="deny",
                            code=code,
                            detail=json.dumps(report, separators=(",", ":")),
                        )
                        emit_jsonrpc(
                            make_tool_error(
                                req_id,
                                code,
                                f"upstream tools/list failed drift check ({code}); forwarding blocked",
                            )
                        )
                        continue
                write_audit(args.audit_log, "upstream_tools_list", method="tools/list", verdict="allow")
                emit_jsonrpc(up_obj)
                continue

            if upstream_child is not None and method == "tools/call":
                params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
                tool_name = params.get("name")
                if not upstream_pinned_ok:
                    write_audit(
                        args.audit_log,
                        "upstream_call_blocked",
                        method="tools/call",
                        tool=str(tool_name),
                        verdict="deny",
                        code="E_DRIFT_TOOL_CHANGED",
                    )
                    emit_jsonrpc(
                        make_tool_error(
                            req_id,
                            "E_DRIFT_TOOL_CHANGED",
                            "upstream tools/list has not passed pinned check-drift verification",
                        )
                    )
                    continue
                # If caller invokes zir.* directly, forward to zir-agent; otherwise gate upstream call.
                if not (isinstance(tool_name, str) and tool_name.startswith("zir.")):
                    up_raw = upstream_child.send_raw(trimmed)
                    up_obj = json.loads(up_raw)
                    write_audit(
                        args.audit_log,
                        "upstream_tool_call",
                        method="tools/call",
                        tool=str(tool_name),
                        verdict="allow",
                    )
                    emit_jsonrpc(up_obj)
                    continue

            # 4. Forward to persistent `zir-agent mcp-stdio` child (preserves 3-lock SessionState).
            zir_raw = zir_child.send_raw(trimmed)
            zir_obj = json.loads(zir_raw)

            # Optional `tools/list` pinning even in direct zir-agent mode.
            if method == "tools/list" and args.tools_baseline:
                ok, code, report = run_tools_drift_check(
                    args.zir_bin, args.tools_baseline, zir_obj, args.tools_strict
                )
                if not ok:
                    write_audit(
                        args.audit_log,
                        "tools_drift",
                        method="tools/list",
                        verdict="deny",
                        code=code,
                        detail=json.dumps(report, separators=(",", ":")),
                    )
                    emit_jsonrpc(
                        make_tool_error(
                            req_id,
                            code,
                            f"tools/list failed pinned drift check ({code})",
                        )
                    )
                    continue

            tool_name = None
            if method == "tools/call" and isinstance(msg.get("params"), dict):
                tn = msg["params"].get("name")
                if isinstance(tn, str):
                    tool_name = tn
            verdict, code = extract_verdict_from_zir_response(zir_obj)
            write_audit(
                args.audit_log,
                "zir_forward",
                method=str(method) if method is not None else None,
                tool=tool_name,
                verdict=verdict,
                code=code,
            )

            # Sanitize error messages returned to untrusted client while keeping full audit log.
            if "error" in zir_obj and isinstance(zir_obj["error"], dict):
                if isinstance(zir_obj["error"].get("message"), str):
                    zir_obj["error"]["message"] = sanitize_client_error(zir_obj["error"]["message"])
            emit_jsonrpc(zir_obj)

        # Clean stdin EOF -> exit 0 (handles Claude Code early-EOF startup reconnects).
        write_audit(args.audit_log, "eof_shutdown", verdict="ok")
        return 0
    finally:
        zir_child.close()
        if upstream_child is not None:
            upstream_child.close()


def parse_args(argv: List[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog=PROXY_NAME,
        description="Thin, zero-dependency outer stdio MCP/proxy adapter for zir-agent.",
    )
    p.add_argument("--zir-bin", required=True, help="Path to the compiled zir-agent binary")
    p.add_argument("--manifest", required=True, help="Path to host-owned host.toml manifest")
    fx = p.add_mutually_exclusive_group()
    fx.add_argument("--fixtures", help="Path to host TOML fixtures file")
    fx.add_argument("--json-fixtures", help="Path to host JSON fixtures file")
    p.add_argument("--allow-request-fixtures", action="store_true")
    p.add_argument("--scan-public-egress-secrets", action="store_true")
    p.add_argument("--max-session-public-bytes", type=int, default=None)
    p.add_argument("--max-session-public-calls", type=int, default=None)
    p.add_argument("--deny-if-session-untrusted", action="append", default=[])
    p.add_argument("--tools-baseline", help="Host-pinned MCP tools/list JSON baseline for check-drift")
    p.add_argument("--tools-strict", action="store_true", help="Pass --strict to check-drift")
    p.add_argument("--upstream-cmd", help="Optional upstream stdio MCP server command to pin/proxy")
    p.add_argument("--audit-log", help="Optional host-owned JSONL audit log file path")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        return serve_stdio(args)
    except BrokenPipeError:
        return 0
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
