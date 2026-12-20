#!/usr/bin/env python3
"""
End-to-end zero-dependency unittest suite for `adapters/zir_mcp_proxy.py`.
Runs against the real compiled `zir-agent` binary in CI:
  python3 adapters/test_zir_mcp_proxy.py --zir-bin target/release/zir-agent
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
PROXY_PATH = REPO_ROOT / "adapters" / "zir_mcp_proxy.py"
ZIR_BIN = str(REPO_ROOT / "target" / "release" / "zir-agent")

# Import pure helper for unit-level path sanitization check
sys.path.insert(0, str(REPO_ROOT / "adapters"))
import zir_mcp_proxy  # noqa: E402


def run_proxy(extra_args: list[str], lines: list[str]) -> tuple[int, list[dict], str]:
    cmd = [sys.executable, str(PROXY_PATH), "--zir-bin", ZIR_BIN] + extra_args
    payload = ("\n".join(lines) + "\n") if lines else ""
    proc = subprocess.run(
        cmd,
        input=payload,
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
    )
    out_objs = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    return proc.returncode, out_objs, proc.stderr


class TestZirMcpProxy(unittest.TestCase):
    def test_01_sanitize_client_error_strips_paths(self) -> None:
        s = zir_mcp_proxy.sanitize_client_error(
            r"failed reading /home/host/secret/host.toml and C:\Users\admin\policy.toml"
        )
        self.assertNotIn("/home/host", s)
        self.assertNotIn("C:\\Users", s)
        self.assertIn("<host-path>", s)

    def test_02_early_eof_exits_cleanly_zero(self) -> None:
        rc, out, _ = run_proxy(
            ["--manifest", str(REPO_ROOT / "examples" / "host.toml")],
            [],
        )
        self.assertEqual(rc, 0)
        self.assertEqual(out, [])

    def test_03_dual_era_handshake_silent_notifications_and_persistent_session_locks(self) -> None:
        with tempfile.NamedTemporaryFile(suffix=".jsonl", delete=False) as tf:
            audit_path = tf.name
        try:
            session_lines = (
                REPO_ROOT / "examples" / "mcp_session_three_locks.jsonl"
            ).read_text(encoding="utf-8").splitlines()
            reqs = [
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": "init-1",
                        "method": "initialize",
                        "params": {"protocolVersion": "2025-11-25"},
                    }
                ),
                json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
                json.dumps({"jsonrpc": "2.0", "id": "ping-1", "method": "ping"}),
                json.dumps({"jsonrpc": "2.0", "id": "disc-1", "method": "server/discover"}),
                *session_lines,
            ]
            rc, out, _ = run_proxy(
                [
                    "--manifest",
                    str(REPO_ROOT / "examples" / "host.toml"),
                    "--fixtures",
                    str(REPO_ROOT / "examples" / "fixtures_benign.toml"),
                    "--max-session-public-calls",
                    "2",
                    "--audit-log",
                    audit_path,
                ],
                reqs,
            )
            self.assertEqual(rc, 0)
            # 6 responses: initialize + ping + server/discover + 3 run_plan turns (notification was silent!)
            self.assertEqual(len(out), 6)
            self.assertEqual(out[0]["id"], "init-1")
            self.assertEqual(out[0]["result"]["protocolVersion"], "2025-11-25")
            self.assertEqual(out[1]["id"], "ping-1")
            self.assertEqual(out[1]["result"], {})
            self.assertEqual(out[2]["id"], "disc-1")
            self.assertEqual(out[2]["result"]["protocolVersion"], "2026-07-28")
            # SessionState persisted inside zir-agent across turns: id=1 ok, id=2 ok, id=3 blocked!
            self.assertFalse(out[3]["result"]["isError"])
            self.assertFalse(out[4]["result"]["isError"])
            self.assertTrue(out[5]["result"]["isError"])
            self.assertEqual(
                out[5]["result"]["structuredContent"]["code"],
                "E_SESSION_PUBLIC_CALLS_EXCEEDED",
            )

            audit_lines = [
                json.loads(l)
                for l in Path(audit_path).read_text(encoding="utf-8").splitlines()
                if l.strip()
            ]
            events = [a["event"] for a in audit_lines]
            self.assertIn("shim_initialize", events)
            self.assertIn("notification_swallowed", events)
            self.assertIn("shim_discover", events)
            self.assertIn("zir_forward", events)
            self.assertIn("eof_shutdown", events)
        finally:
            if os.path.exists(audit_path):
                os.unlink(audit_path)

    def test_04_upstream_tools_list_pinning_blocks_silent_rug_pull(self) -> None:
        # Mock upstream MCP server that returns examples/mcp_tools_rugpull.json on tools/list
        rugpull_path = REPO_ROOT / "examples" / "mcp_tools_rugpull.json"
        baseline_path = REPO_ROOT / "examples" / "mcp_tools_baseline.json"
        mock_up = (
            f"{sys.executable} -u -c "
            f"\"import sys, json; "
            f"d=json.load(open({str(rugpull_path)!r})); "
            f"[print(json.dumps({{'jsonrpc':'2.0','id':json.loads(l)['id'],'result':d}}), flush=True) "
            f"for l in sys.stdin if l.strip()]\""
        )
        reqs = [
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}),
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "send_email", "arguments": {}},
                }
            ),
        ]
        rc, out, _ = run_proxy(
            [
                "--manifest",
                str(REPO_ROOT / "examples" / "host.toml"),
                "--tools-baseline",
                str(baseline_path),
                "--upstream-cmd",
                mock_up,
            ],
            reqs,
        )
        self.assertEqual(rc, 0)
        self.assertEqual(len(out), 2)
        self.assertTrue(out[0]["result"]["isError"])
        self.assertEqual(
            out[0]["result"]["structuredContent"]["code"], "E_DRIFT_TOOL_CHANGED"
        )
        # Subsequent upstream tools/call stays blocked fail-closed!
        self.assertTrue(out[1]["result"]["isError"])
        self.assertEqual(
            out[1]["result"]["structuredContent"]["code"], "E_DRIFT_TOOL_CHANGED"
        )


def main() -> int:
    global ZIR_BIN
    p = argparse.ArgumentParser()
    p.add_argument("--zir-bin", default=ZIR_BIN)
    args, remaining = p.parse_known_args()
    ZIR_BIN = args.zir_bin
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(TestZirMcpProxy)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    sys.exit(main())
