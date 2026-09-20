from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest import mock


PROJECT_ROOT = Path(__file__).resolve().parents[1]
WORKER = PROJECT_ROOT / "data" / "python" / "pseudoforge_ghidra_worker.py"


def invoke(request: dict[str, object]) -> tuple[subprocess.CompletedProcess[str], dict[str, object]]:
    completed = subprocess.run(
        [sys.executable, str(WORKER)],
        input=json.dumps(request),
        text=True,
        capture_output=True,
        check=False,
        cwd=PROJECT_ROOT,
        timeout=60,
    )
    return completed, json.loads(completed.stdout)


class GhidraWorkerTests(unittest.TestCase):
    def test_ping_reports_bundled_engine_and_adapter(self) -> None:
        completed, response = invoke({"command": "ping"})

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertTrue(response["ok"])
        self.assertEqual("0.1.8", response["pseudoforge_version"])
        self.assertEqual("ghidra_high_pcode_v1", response["adapter"])

    def test_analyze_normalizes_ghidra_types_and_persists_forge(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            forge = root / "sample.forge"
            request = {
                "command": "analyze",
                "capture": {
                    "name": "DriverDispatch",
                    "ea": "0x401000",
                    "source_path": str(root / "driver.sys"),
                    "prototype": "undefined4 DriverDispatch(longlong request)",
                    "pseudocode": (
                        "undefined4 DriverDispatch(longlong request)\n"
                        "{\n"
                        "  if (request == 0) {\n"
                        "    return 0xC000000D;\n"
                        "  }\n"
                        "  return 0;\n"
                        "}\n"
                    ),
                    "profile_context": {"architecture": "x86_64"},
                },
                "helper_captures": [],
                "disasm_slices": [],
                "options": {
                    "forge_path": str(forge),
                    "target_path": str(root / "driver.sys"),
                    "projection_policy": "review_only",
                    "helper_depth": 1,
                    "llm": {"enabled": False},
                },
            }

            completed, response = invoke(request)

            self.assertEqual(0, completed.returncode, completed.stderr)
            self.assertTrue(response["ok"])
            self.assertEqual("ghidra_high_pcode_v1", response["adapter"])
            self.assertIn("_DWORD DriverDispatch(__int64 request)", response["normalized_text"])
            self.assertIn("STATUS_INVALID_PARAMETER", response["cleaned_text"])
            self.assertTrue(forge.is_file())

            listed, stored = invoke({"command": "list_forge", "path": str(forge)})
            self.assertEqual(0, listed.returncode, listed.stderr)
            self.assertEqual(1, len(stored["sections"]))
            self.assertEqual("DriverDispatch", stored["sections"][0]["name"])

    def test_protocol_errors_are_machine_readable(self) -> None:
        completed, response = invoke({"command": "not-a-command"})

        self.assertNotEqual(0, completed.returncode)
        self.assertFalse(response["ok"])
        self.assertEqual("ValueError", response["error_type"])
        self.assertIn("unsupported command", response["error"])

    def test_provider_catalog_and_static_model_discovery_match_upstream(self) -> None:
        completed, catalog = invoke({"command": "provider_catalog"})

        self.assertEqual(0, completed.returncode, completed.stderr)
        providers = {item["id"]: item for item in catalog["providers"]}
        self.assertEqual(11, len(providers))
        self.assertEqual("gpt-5-mini", providers["openai_compatible"]["default_model"])
        self.assertIn("deepseek_api", providers)
        self.assertTrue(providers["openrouter"]["requires_api_key"])

        discovered, models = invoke(
            {"command": "discover_models", "provider": "claude_cli", "timeout_seconds": 5}
        )
        self.assertEqual(0, discovered.returncode, discovered.stderr)
        self.assertEqual("static provider list", models["source"])
        self.assertIn("claude-sonnet-4-6", models["models"])

    def test_settings_status_reports_profile_and_target_context(self) -> None:
        completed, response = invoke(
            {
                "command": "settings_status",
                "profile_dir": "",
                "source_path": "/tmp/example.sys",
                "profile_context": {
                    "platform": "windows",
                    "architecture": "x86_64",
                    "format": "pe",
                },
            }
        )

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("0.1.8", response["pseudoforge_version"])
        self.assertGreaterEqual(len(response["available_domain_packs"]), 20)
        self.assertEqual("example.sys", response["target_context"]["image_name"])

    def test_focused_force_deterministic_never_invokes_configured_provider(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            request = {
                "command": "analyze",
                "capture": {
                    "name": "Dispatch",
                    "ea": "0x402000",
                    "source_path": str(Path(directory) / "driver.sys"),
                    "pseudocode": (
                        "int Dispatch(unsigned int code)\n"
                        "{\n"
                        "  switch (code) { case 0x222000: return 0; default: return 0xC000000D; }\n"
                        "}\n"
                    ),
                },
                "helper_captures": [],
                "helper_capture_ledger": [
                    {
                        "name": "FUN_401000",
                        "depth": 1,
                        "status": "capture_unavailable",
                        "reason": "test fixture",
                    }
                ],
                "disasm_slices": [],
                "options": {
                    "case_values": ["0x222000"],
                    "case_report": "buffer",
                    "helper_depth": 2,
                    "projection_policy": "review_only",
                    "force_deterministic": True,
                    "llm": {
                        "enabled": True,
                        "provider": "openai_compatible",
                        "base_url": "http://127.0.0.1:1/v1",
                        "model": "never-called",
                        "api_key": "unused",
                        "timeout_seconds": 5,
                    },
                },
            }

            completed, response = invoke(request)

        self.assertEqual(0, completed.returncode, completed.stderr)
        self.assertEqual("forced_deterministic", response["llm_status"])
        self.assertIn(
            "buffer_contract_helper_capture_ledger",
            response["plan"]["rule_report"],
        )
        self.assertIn("# PseudoForge Buffer Contract Deep Analysis", response["case_report"])

    def test_nonfocused_service_schema_and_deterministic_provider_bypass(self) -> None:
        from data.python import pseudoforge_ghidra_worker as worker

        for export in (False, True):
            with self.subTest(export=export), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                request = {
                    "command": "analyze",
                    "capture": {
                        "name": "Example",
                        "ea": "0x401000",
                        "source_path": str(root / "sample.bin"),
                        "pseudocode": "int Example(void) { return 0; }\n",
                    },
                    "helper_captures": [],
                    "helper_capture_ledger": [],
                    "disasm_slices": [],
                    "options": {
                        "projection_policy": "balanced",
                        "helper_depth": 1,
                        "target_path": str(root / "sample.bin"),
                        "forge_path": str(root / "sample.forge"),
                        "force_deterministic": True,
                        "llm": {"enabled": True, "provider": "must-not-be-created"},
                    },
                }
                if export:
                    request["options"]["output_dir"] = str(root / "export")
                original = deepcopy(request)
                with mock.patch.object(
                    worker, "_rename_provider", side_effect=AssertionError("provider attempted")
                ) as provider:
                    response = worker._analyze(request)
                provider.assert_not_called()
                self.assertEqual(original, request)
                self.assertEqual("forced_deterministic", response["llm_status"])
                self.assertTrue(response["ok"])
                self.assertEqual("analyze", response["command"])
                self.assertEqual("Example", response["function"])
                self.assertEqual(0x401000, response["ea"])
                self.assertEqual("", response["case_report"])
                self.assertIsInstance(response["plan"], dict)
                self.assertIsInstance(response["prototype_proposal"], dict)
                self.assertIsInstance(response["warnings"], list)
                self.assertEqual("balanced", response["plan"]["projection_policy"])
                self.assertEqual(str(root / "sample.forge"), response["forge_path"])
                self.assertTrue((root / "sample.forge").is_file())
                self.assertEqual(export, "cleaned_pseudocode" in response["artifacts"])
                # The worker still supplies the aggregate; the Java session strips it.
                self.assertIn("Example", response["forge_text"])

    def test_nonforced_analysis_preserves_configured_provider_selection(self) -> None:
        from data.python import pseudoforge_ghidra_worker as worker

        capture = worker._capture_from_request({
            "name": "Example", "ea": "0x401000",
            "pseudocode": "int Example(void) { return 0; }\n",
        })
        configured = {"enabled": True, "provider": "mocked-provider"}
        with mock.patch.object(worker, "_rename_provider", return_value=None) as provider:
            _, status = worker._build_plan({"options": {"llm": configured}}, capture, {}, [])
        provider.assert_called_once_with(configured)
        self.assertEqual("disabled", status)

    def test_ghidra_default_identifiers_are_adapted_and_restored_everywhere(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            request = {
                "command": "analyze",
                "capture": {
                    "name": "FUN_00401000",
                    "ea": "0x401000",
                    "source_path": str(root / "sample.bin"),
                    "prototype": "undefined4 FUN_00401000(undefined4 param_1)",
                    "pseudocode": (
                        "undefined4 FUN_00401000(undefined4 param_1)\n"
                        "{\n"
                        "  int iVar1;\n"
                        "  iVar1 = FUN_00402000(param_1);\n"
                        "  return iVar1;\n"
                        "}\n"
                    ),
                    "lvars": [
                        {
                            "name": "param_1",
                            "type": "undefined4",
                            "is_arg": True,
                            "index": 0,
                            "location": "register:4",
                            "identity": "parameter-identity",
                            "name_locked": False,
                        },
                        {
                            "name": "iVar1",
                            "type": "int",
                            "is_arg": False,
                            "index": 0,
                            "location": "stack[-0x8]:4",
                            "identity": "local-identity",
                            "name_locked": False,
                        },
                    ],
                    "calls": ["FUN_00402000"],
                    "ir_evidence": {
                        "schema": "pseudoforge_ir_evidence_v1",
                        "adapter": "ghidra_high_pcode_v1",
                        "source": "ghidra_high_pcode",
                        "available": True,
                        "local_type_snapshots": [
                            {
                                "name": "iVar1",
                                "type_text": "int",
                                "source": "ghidra_high_local",
                                "confidence": 0.95,
                            }
                        ],
                    },
                },
                "helper_captures": [],
                "helper_capture_ledger": [],
                "disasm_slices": [],
                "options": {
                    "output_dir": str(root / "export"),
                    "forge_path": str(root / "sample.forge"),
                    "target_path": str(root / "sample.bin"),
                    "projection_policy": "review_only",
                    "llm": {"enabled": False},
                },
            }

            completed, response = invoke(request)

            self.assertEqual(0, completed.returncode, completed.stderr)
            aliases = {
                item["ghidra"]: item["engine"]
                for item in response["identifier_adapter"]["aliases"]
            }
            self.assertEqual("sub_00401000", aliases["FUN_00401000"])
            self.assertEqual("sub_00402000", aliases["FUN_00402000"])
            self.assertEqual("a1", aliases["param_1"])
            self.assertEqual("v1", aliases["iVar1"])
            self.assertEqual("FUN_00401000", response["function"])
            self.assertIn("FUN_00401000", response["normalized_text"])
            self.assertIn("FUN_00402000", response["cleaned_text"])
            self.assertNotIn("sub_00401000", response["cleaned_text"])
            renames = response["plan"]["renames"]
            parameter_rename = next(item for item in renames if item["old"] == "param_1")
            self.assertEqual("argument0", parameter_rename["new"])
            self.assertEqual("parameter-identity", parameter_rename["identity"])

            for key in ("raw_pseudocode", "cleaned_pseudocode", "rename_map"):
                artifact = Path(response["artifacts"][key]).read_text(encoding="utf-8")
                self.assertNotIn("sub_00401000", artifact, key)
                self.assertNotIn("sub_00402000", artifact, key)
                self.assertIn("FUN_00401000", artifact, key)
            forge_text = (root / "sample.forge").read_text(encoding="utf-8")
            self.assertIn("FUN_00401000", forge_text)
            self.assertNotIn("sub_00401000", forge_text)


if __name__ == "__main__":
    unittest.main()
