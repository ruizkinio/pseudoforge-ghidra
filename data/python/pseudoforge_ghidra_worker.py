#!/usr/bin/env python3
"""JSON bridge between the native Ghidra extension and PseudoForge's Python core.

The process accepts exactly one JSON request on stdin and emits exactly one JSON
response on stdout. Diagnostics are redirected to stderr so the protocol remains
machine-readable.
"""

from __future__ import annotations

import json
import os
import re
import sys
import traceback
from copy import deepcopy
from contextlib import redirect_stdout
from dataclasses import asdict, dataclass, fields, replace
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _construct(cls: type, value: object) -> Any:
    data = value if isinstance(value, dict) else {}
    allowed = {item.name for item in fields(cls)}
    return cls(**{key: item for key, item in data.items() if key in allowed})


def _int_value(value: object) -> int:
    if isinstance(value, int):
        return value
    text = str(value or "0").strip()
    return int(text, 0)


def _normalize_ghidra_pseudocode(text: str) -> str:
    """Translate Ghidra primitive spellings into forms understood by the core.

    PseudoForge's semantic engine is C-like, but a handful of its mature kernel
    matchers intentionally recognize Hex-Rays width tokens. This adapter keeps
    Ghidra's control flow and names intact while normalizing only equivalent
    primitive type spellings.
    """

    result = str(text or "").replace("\r\n", "\n").replace("\r", "\n")
    replacements = (
        (r"\bundefined16\b", "_OWORD"),
        (r"\bundefined8\b", "_QWORD"),
        (r"\bundefined4\b", "_DWORD"),
        (r"\bundefined2\b", "_WORD"),
        (r"\bundefined1\b", "_BYTE"),
        (r"\bundefined\b", "_BYTE"),
        (r"\bulonglong\b", "unsigned __int64"),
        (r"\blonglong\b", "__int64"),
        (r"\bushort\b", "unsigned short"),
        (r"\buchar\b", "unsigned char"),
    )
    for pattern, replacement in replacements:
        result = re.sub(pattern, replacement, result)
    return result.strip() + "\n"


_IDENTIFIER_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_GHIDRA_FUNCTION_RE = re.compile(r"(?i)^FUN_([0-9a-f]+)$")
_GHIDRA_THUNK_RE = re.compile(r"(?i)^thunk_FUN_([0-9a-f]+)$")
_GHIDRA_DATA_RE = re.compile(r"(?i)^DAT_([0-9a-f]+)$")
_GHIDRA_AUTO_PARAMETER_RE = re.compile(
    r"(?i)^(?:param|parameter|arg)_?\d+$"
)
_GHIDRA_AUTO_LOCAL_RE = re.compile(
    r"(?i)^(?:local_[0-9a-f]+|[a-z]{1,6}Var\d+(?:_\d+)?|"
    r"(?:unaff|extraout|in)_[A-Za-z0-9_]+|(?:register|stack)0x[0-9a-f]+)$"
)


def _replace_identifiers(text: object, mapping: dict[str, str]) -> str:
    value = str(text or "")
    if not value or not mapping:
        return value
    return _IDENTIFIER_RE.sub(lambda match: mapping.get(match.group(0), match.group(0)), value)


def _rewrite_strings(value: Any, mapping: dict[str, str]) -> Any:
    if isinstance(value, str):
        return _replace_identifiers(value, mapping)
    if isinstance(value, list):
        return [_rewrite_strings(item, mapping) for item in value]
    if isinstance(value, tuple):
        return tuple(_rewrite_strings(item, mapping) for item in value)
    if isinstance(value, dict):
        return {
            _replace_identifiers(key, mapping) if isinstance(key, str) else key:
                _rewrite_strings(item, mapping)
            for key, item in value.items()
        }
    return value


def _all_strings(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) or isinstance(value, tuple):
        result: list[str] = []
        for item in value:
            result.extend(_all_strings(item))
        return result
    if isinstance(value, dict):
        result = []
        for item in value.values():
            result.extend(_all_strings(item))
        return result
    return []


def _global_symbol_aliases(*payloads: Any) -> dict[str, str]:
    """Map Ghidra's default global names to the spellings expected upstream.

    PseudoForge has mature rules for Hex-Rays' ``sub_`` and ``unk_`` names.
    Ghidra's equivalent defaults are ``FUN_`` and ``DAT_``.  The mapping is
    token-only and reversible; collision checks ensure an existing user symbol
    is never merged with an adapter alias.
    """

    identifiers: set[str] = set()
    for payload in payloads:
        for text in _all_strings(payload):
            identifiers.update(_IDENTIFIER_RE.findall(text))
    aliases: dict[str, str] = {}
    claimed = set(identifiers)
    for name in sorted(identifiers):
        candidate = ""
        match = _GHIDRA_THUNK_RE.fullmatch(name)
        if match:
            candidate = "j_sub_" + match.group(1)
        else:
            match = _GHIDRA_FUNCTION_RE.fullmatch(name)
            if match:
                candidate = "sub_" + match.group(1)
            else:
                match = _GHIDRA_DATA_RE.fullmatch(name)
                if match:
                    candidate = "unk_" + match.group(1)
        if not candidate or candidate in claimed:
            continue
        aliases[name] = candidate
        claimed.add(candidate)
    return aliases


def _is_auto_variable(item: dict[str, Any]) -> bool:
    name = str(item.get("name", ""))
    if not name or name == "this":
        return False
    if "name_locked" in item:
        return not bool(item.get("name_locked"))
    if bool(item.get("is_arg", False)):
        return bool(_GHIDRA_AUTO_PARAMETER_RE.fullmatch(name))
    return bool(_GHIDRA_AUTO_LOCAL_RE.fullmatch(name))


def _variable_aliases(
    payload: dict[str, Any],
    global_aliases: dict[str, str],
    ordinal_base: int = 0,
) -> dict[str, str]:
    """Create collision-free IDA-style aliases for Ghidra auto variables."""

    identifiers: set[str] = set()
    for text in _all_strings(payload):
        identifiers.update(_IDENTIFIER_RE.findall(text))
    claimed = identifiers | set(global_aliases.values())
    aliases: dict[str, str] = {}
    local_ordinal = 0
    for item in payload.get("lvars", []) or []:
        if not isinstance(item, dict):
            continue
        is_argument = bool(item.get("is_arg", False))
        if is_argument:
            try:
                ordinal = ordinal_base + max(0, int(item.get("index", 0))) + 1
            except (TypeError, ValueError):
                ordinal = ordinal_base + 1
            prefix = "a"
        else:
            local_ordinal += 1
            ordinal = ordinal_base + local_ordinal
            prefix = "v"
        old_name = str(item.get("name", ""))
        if not _is_auto_variable(item) or old_name in aliases:
            continue
        candidate = "%s%d" % (prefix, ordinal)
        while candidate in claimed:
            ordinal += 1
            candidate = "%s%d" % (prefix, ordinal)
        aliases[old_name] = candidate
        claimed.add(candidate)
    return aliases


@dataclass(slots=True)
class _IdentifierAdapter:
    forward: dict[str, str]
    reverse_mapping: dict[str, str] | None = None

    @property
    def reverse(self) -> dict[str, str]:
        if self.reverse_mapping is not None:
            return self.reverse_mapping
        return {value: key for key, value in self.forward.items()}

    def payload_for_engine(self, payload: dict[str, Any]) -> dict[str, Any]:
        result = deepcopy(payload)
        for key in ("name", "prototype", "pseudocode"):
            if key in result:
                result[key] = _replace_identifiers(result.get(key, ""), self.forward)
        result["calls"] = [
            _replace_identifiers(item, self.forward) for item in result.get("calls", []) or []
        ]
        for item in result.get("lvars", []) or []:
            if isinstance(item, dict) and "name" in item:
                item["name"] = self.forward.get(str(item.get("name", "")), item.get("name", ""))
        if isinstance(result.get("ir_evidence"), dict):
            result["ir_evidence"] = _rewrite_strings(result["ir_evidence"], self.forward)
        return result

    def restore_text(self, value: object) -> str:
        return _replace_identifiers(value, self.reverse)

    def restore_value(self, value: Any) -> Any:
        return _rewrite_strings(value, self.reverse)


def _local_variables(payload: object) -> list[Any]:
    from ida_pseudoforge.core.plan_schema import LocalVariable

    return [_construct(LocalVariable, item) for item in payload or [] if isinstance(item, dict)]


def _ir_evidence(payload: object) -> Any:
    from ida_pseudoforge.core.plan_schema import (
        IrCallSiteSignature,
        IrConstantOrigin,
        IrEvidence,
        IrLocalTypeSnapshot,
        IrUseDefChain,
        IrValueRange,
    )

    data = dict(payload) if isinstance(payload, dict) else {}
    return IrEvidence(
        schema=str(data.get("schema", "pseudoforge_ir_evidence_v1")),
        adapter=str(data.get("adapter", "ghidra_high_pcode_v1")),
        source=str(data.get("source", "ghidra_high_pcode")),
        available=bool(data.get("available", False)),
        use_def_chains=[
            _construct(IrUseDefChain, item)
            for item in data.get("use_def_chains", [])
            if isinstance(item, dict)
        ],
        value_ranges=[
            _construct(IrValueRange, item)
            for item in data.get("value_ranges", [])
            if isinstance(item, dict)
        ],
        local_type_snapshots=[
            _construct(IrLocalTypeSnapshot, item)
            for item in data.get("local_type_snapshots", [])
            if isinstance(item, dict)
        ],
        constant_origins=[
            _construct(IrConstantOrigin, item)
            for item in data.get("constant_origins", [])
            if isinstance(item, dict)
        ],
        call_site_signatures=[
            _construct(IrCallSiteSignature, item)
            for item in data.get("call_site_signatures", [])
            if isinstance(item, dict)
        ],
        diagnostics=[str(item) for item in data.get("diagnostics", [])],
    )


def _capture_from_request(payload: dict[str, Any]) -> Any:
    from ida_pseudoforge.core.capture import build_target_context, capture_from_pseudocode
    from ida_pseudoforge.profiles.loader import (
        active_domain_pack_ids,
        active_domain_pack_manifests,
        active_profile_root,
    )

    raw_text = str(payload.get("pseudocode", ""))
    pseudocode = _normalize_ghidra_pseudocode(raw_text)
    profile_context = dict(payload.get("profile_context", {}) or {})
    profile_context.setdefault("decompiler", "ghidra")
    profile_context.setdefault("enable_textual_ir_evidence", True)
    capture = capture_from_pseudocode(
        pseudocode,
        name=str(payload.get("name", "")),
        ea=_int_value(payload.get("ea", 0)),
        source_path=str(payload.get("source_path", "")),
        profile_context=profile_context,
    )
    supplied_prototype = str(payload.get("prototype", "")).strip()
    if supplied_prototype:
        capture.prototype = _normalize_ghidra_pseudocode(supplied_prototype).strip()
    supplied_lvars = _local_variables(payload.get("lvars", []))
    if supplied_lvars:
        capture.lvars = supplied_lvars
    supplied_calls = [str(item) for item in payload.get("calls", []) if str(item)]
    if supplied_calls:
        capture.calls = sorted(set(capture.calls) | set(supplied_calls))
    supplied_ir = payload.get("ir_evidence")
    if isinstance(supplied_ir, dict):
        capture.ir_evidence = _ir_evidence(supplied_ir)
    capture.target_context = build_target_context(
        capture.source_path,
        capture.profile_context,
        profile_root=active_profile_root(),
        active_domain_packs=active_domain_pack_ids(),
        call_names=capture.calls,
        function_name=capture.name,
        domain_pack_manifests=active_domain_pack_manifests(),
    )
    return capture


def _helper_captures(
    payload: object,
    global_aliases: dict[str, str] | None = None,
) -> tuple[dict[str, Any], list[_IdentifierAdapter]]:
    result: dict[str, Any] = {}
    adapters: list[_IdentifierAdapter] = []
    shared_aliases = dict(global_aliases or {})
    for helper_index, item in enumerate(payload or []):
        if not isinstance(item, dict):
            continue
        aliases = dict(shared_aliases)
        aliases.update(_variable_aliases(item, shared_aliases, (helper_index + 1) * 1000))
        adapter = _IdentifierAdapter(aliases)
        adapters.append(adapter)
        capture = _capture_from_request(adapter.payload_for_engine(item))
        if capture.name and capture.name not in result:
            result[capture.name] = capture
        requested_name = _replace_identifiers(
            str(item.get("_requested_name", "")).strip(), shared_aliases
        )
        if requested_name and requested_name not in result:
            result[requested_name] = capture
    return result, adapters


def _disasm_slices(payload: object) -> list[Any]:
    from ida_pseudoforge.core.disasm_contracts import DisasmCaseSlice, DisasmInstruction

    result = []
    for item in payload or []:
        if not isinstance(item, dict):
            continue
        instructions = []
        for instruction in item.get("instructions", []):
            if not isinstance(instruction, dict):
                continue
            instructions.append(
                DisasmInstruction(
                    ea=_int_value(instruction.get("ea", 0)),
                    mnemonic=str(instruction.get("mnemonic", "")),
                    operands=[str(value) for value in instruction.get("operands", [])],
                    text=str(instruction.get("text", "")),
                    successors=[
                        _int_value(value) for value in instruction.get("successors", [])
                    ],
                    call_target=str(instruction.get("call_target", "")),
                    branch_taken_reject=bool(
                        instruction.get("branch_taken_reject", False)
                    ),
                    is_terminal=bool(instruction.get("is_terminal", False)),
                )
            )
        result.append(
            DisasmCaseSlice(
                command_value=_int_value(item.get("command_value", 0)),
                function_ea=_int_value(item.get("function_ea", 0)),
                function_name=str(item.get("function_name", "")),
                dispatcher=str(item.get("dispatcher", "")),
                entry_ea=_int_value(item.get("entry_ea", 0)),
                instructions=instructions,
                warnings=[str(value) for value in item.get("warnings", [])],
                evidence=str(item.get("evidence", "Ghidra listing CFG slice")),
            )
        )
    return result


def _rename_provider(settings: dict[str, Any]) -> Any:
    if not bool(settings.get("enabled", False)):
        return None
    from ida_pseudoforge.config import LlmConfig
    from ida_pseudoforge.models.provider_factory import build_rename_provider

    config = LlmConfig(
        enabled=True,
        provider=str(settings.get("provider", "openai_compatible")),
        base_url=str(settings.get("base_url", "")),
        model=str(settings.get("model", "")),
        timeout_seconds=max(5, min(600, int(settings.get("timeout_seconds", 60) or 60))),
        command_template=str(settings.get("command_template", "")),
        extra_headers={
            str(key): str(value)
            for key, value in dict(settings.get("extra_headers", {}) or {}).items()
        },
    )
    return build_rename_provider(config, api_key=str(settings.get("api_key", "")))


def _build_plan(request: dict[str, Any], capture: Any, helpers: dict[str, Any], slices: list[Any]) -> tuple[Any, str]:
    from ida_pseudoforge.core.llm_failures import format_llm_fallback_warning
    from ida_pseudoforge.core.lvar_analysis import build_clean_plan

    options = dict(request.get("options", {}) or {})
    case_values = [_int_value(item) for item in options.get("case_values", [])]
    kwargs = {
        "rule_dirs": [str(item) for item in options.get("rule_dirs", []) if str(item)],
        "helper_captures": helpers or None,
        "buffer_contract_case_values": case_values or None,
        "buffer_contract_helper_depth": max(0, min(4, int(options.get("helper_depth", 2) or 2))),
        "buffer_contract_disasm_slices": slices or None,
        "projection_policy": str(options.get("projection_policy", "review_only")),
    }
    if bool(options.get("force_deterministic", False)):
        return build_clean_plan(capture, **kwargs), "forced_deterministic"
    llm = dict(options.get("llm", {}) or {})
    provider = _rename_provider(llm)
    if provider is None:
        return build_clean_plan(capture, **kwargs), "disabled"
    try:
        return build_clean_plan(capture, rename_provider=provider, **kwargs), "ok"
    except Exception as exc:
        plan = build_clean_plan(capture, **kwargs)
        plan.warnings.insert(0, format_llm_fallback_warning(exc))
        return plan, "failed_fallback"


def _render_with_helper_aliases(capture: Any, plan: Any, helpers: dict[str, Any]) -> str:
    from ida_pseudoforge.core.render import render_cleaned_pseudocode

    if not helpers:
        return render_cleaned_pseudocode(
            capture, plan, apply_validated_layout_rewrites=True
        )
    from ida_pseudoforge.core.helper_aliases import (
        apply_runtime_helper_aliases,
        infer_runtime_helper_aliases_from_texts,
        is_runtime_helper_alias_advisory,
    )

    aliases = infer_runtime_helper_aliases_from_texts(
        item.pseudocode for item in helpers.values()
    )
    render_plan = plan
    if aliases and plan.warnings:
        warnings = [
            warning
            for warning in plan.warnings
            if not is_runtime_helper_alias_advisory(warning, aliases)
        ]
        if len(warnings) != len(plan.warnings):
            render_plan = replace(plan, warnings=warnings)
    cleaned = render_cleaned_pseudocode(
        capture, render_plan, apply_validated_layout_rewrites=True
    )
    return apply_runtime_helper_aliases(cleaned, aliases) if aliases else cleaned


def _prototype_proposal(capture: Any, plan: Any) -> dict[str, Any]:
    try:
        from ida_pseudoforge.ida.actions import _build_type_assisted_prototype_proposal

        return asdict(_build_type_assisted_prototype_proposal(capture, plan))
    except Exception as exc:
        return {
            "prototype": capture.prototype,
            "profile_ids": [],
            "evidence": [],
            "blockers": ["proposal_error:%s" % exc],
            "corrections": [],
        }


def _case_report(
    request: dict[str, Any],
    capture: Any,
    plan: Any,
    helpers: dict[str, Any],
    helper_capture_ledger: list[dict[str, Any]],
) -> str:
    options = dict(request.get("options", {}) or {})
    values = [_int_value(item) for item in options.get("case_values", [])]
    if not values:
        return ""
    command_value = values[0]
    helper_depth = int(options.get("helper_depth", 2) or 2)
    report_kind = str(options.get("case_report", "buffer"))
    if report_kind == "selector":
        from ida_pseudoforge.core.ioctl_analysis import render_selector_path_analysis_report

        return render_selector_path_analysis_report(
            capture, plan, command_value, helper_depth=helper_depth
        )
    from ida_pseudoforge.ida.actions import _format_buffer_contract_case_preview

    return _format_buffer_contract_case_preview(
        capture,
        plan,
        command_value,
        helpers,
        helper_candidates=[
            str(item.get("name", ""))
            for item in helper_capture_ledger
            if str(item.get("name", ""))
        ] or sorted(helpers),
        helper_capture_ledger=helper_capture_ledger,
        helper_depth=helper_depth,
    )


def _restore_artifact_identifiers(
    artifacts: dict[str, str], adapter: _IdentifierAdapter
) -> None:
    for artifact_path in artifacts.values():
        path = Path(artifact_path)
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
            restored = adapter.restore_text(text)
            if restored != text:
                path.write_text(restored, encoding="utf-8")
        except (OSError, UnicodeError):
            # All upstream bundle artifacts are UTF-8 text today.  Keep this
            # forward-compatible if a future engine version adds a binary artifact.
            continue


def _analyze(request: dict[str, Any]) -> dict[str, Any]:
    from ida_pseudoforge.core.export_bundle import write_export_bundle
    from ida_pseudoforge.core.forge_store import write_forge_function
    from ida_pseudoforge.core.render_warnings import export_warnings
    from ida_pseudoforge.profiles.loader import (
        active_profile_manifests,
        active_profile_names,
        active_profile_root,
        configure_profile_dir,
        profile_load_warnings,
    )
    from ida_pseudoforge.version import VERSION

    options = dict(request.get("options", {}) or {})
    configure_profile_dir(str(options.get("profile_dir", "")))
    capture_payload = dict(request.get("capture", {}) or {})
    helper_payloads = [
        dict(item)
        for item in request.get("helper_captures", []) or []
        if isinstance(item, dict)
    ]
    raw_ledger = [
        dict(item)
        for item in request.get("helper_capture_ledger", [])
        if isinstance(item, dict)
    ]
    raw_slices = request.get("disasm_slices", [])
    global_aliases = _global_symbol_aliases(
        capture_payload, helper_payloads, raw_ledger, raw_slices
    )
    primary_aliases = dict(global_aliases)
    primary_aliases.update(_variable_aliases(capture_payload, global_aliases))
    engine_adapter = _IdentifierAdapter(primary_aliases)
    capture = _capture_from_request(engine_adapter.payload_for_engine(capture_payload))
    display_capture = _capture_from_request(capture_payload)
    helpers, helper_adapters = _helper_captures(helper_payloads, global_aliases)

    combined_reverse = dict(engine_adapter.reverse)
    for helper_adapter in helper_adapters:
        for engine_name, ghidra_name in helper_adapter.reverse.items():
            existing = combined_reverse.get(engine_name)
            if existing is None or existing == ghidra_name:
                combined_reverse[engine_name] = ghidra_name
    display_adapter = _IdentifierAdapter(primary_aliases, combined_reverse)

    slices = _disasm_slices(_rewrite_strings(raw_slices, global_aliases))
    helper_capture_ledger = _rewrite_strings(raw_ledger, global_aliases)
    # Upstream captures up to eight direct helpers during ordinary rendering
    # only for runtime helper aliases.  Deep helper evidence participates in
    # the plan exclusively for focused selector/buffer analysis.
    plan_helpers = helpers if options.get("case_values") else {}
    plan, llm_status = _build_plan(request, capture, plan_helpers, slices)
    if helper_capture_ledger and options.get("case_values"):
        plan.rule_report = dict(plan.rule_report or {})
        plan.rule_report["buffer_contract_helper_capture_ledger"] = helper_capture_ledger
        status_counts: dict[str, int] = {}
        for item in helper_capture_ledger:
            status = str(item.get("status", "unknown") or "unknown")
            status_counts[status] = status_counts.get(status, 0) + 1
        plan.rule_report["buffer_contract_helper_capture_status_counts"] = dict(
            sorted(status_counts.items())
        )
    cleaned_engine = _render_with_helper_aliases(capture, plan, helpers)
    cleaned = display_adapter.restore_text(cleaned_engine)
    artifacts: dict[str, str] = {}

    forge_path = str(options.get("forge_path", ""))
    forge_text = ""
    forge_error = ""
    if forge_path:
        target_path = str(options.get("target_path", "")) or display_capture.source_path
        try:
            forge_text = write_forge_function(
                forge_path, target_path, display_capture, plan, cleaned
            )
            artifacts["forge"] = forge_path
        except Exception as exc:
            forge_error = str(exc)
            plan.warnings.insert(0, "Forge file write failed: %s" % exc)

    output_dir = str(options.get("output_dir", ""))
    if output_dir:
        artifacts.update(
            write_export_bundle(
                output_dir,
                capture,
                plan,
                entrypoint="ghidra_interactive",
                cleaned_text=cleaned_engine,
                apply_validated_layout_rewrites=bool(
                    options.get("apply_validated_layout_rewrites", True)
                ),
            )
        )
        _restore_artifact_identifiers(
            {key: value for key, value in artifacts.items() if key != "forge"},
            display_adapter,
        )

    warnings = display_adapter.restore_value(export_warnings(plan))
    plan_payload = display_adapter.restore_value(plan.to_dict())
    proposal = display_adapter.restore_value(_prototype_proposal(capture, plan))
    case_report = display_adapter.restore_text(
        _case_report(request, capture, plan, helpers, helper_capture_ledger)
    )
    return {
        "ok": True,
        "command": "analyze",
        "pseudoforge_version": VERSION,
        "adapter": "ghidra_high_pcode_v1",
        "function": display_capture.name,
        "ea": capture.ea,
        "fingerprint": plan.input_fingerprint,
        "raw_text": str(dict(request.get("capture", {}) or {}).get("pseudocode", "")),
        "normalized_text": display_capture.pseudocode,
        "cleaned_text": cleaned,
        "case_report": case_report,
        "warnings": warnings,
        "plan": plan_payload,
        "prototype_proposal": proposal,
        "llm_status": llm_status,
        "identifier_adapter": {
            "schema": "ghidra_ida_identifier_alias_v1",
            "aliases": [
                {"ghidra": old, "engine": new}
                for old, new in sorted(primary_aliases.items())
            ],
        },
        "artifacts": artifacts,
        "forge_path": forge_path,
        "forge_text": forge_text,
        "forge_error": forge_error,
        "profile_root": active_profile_root(),
        "active_profiles": active_profile_names(),
        "profile_manifests": active_profile_manifests(),
        "profile_warnings": profile_load_warnings(),
        "target_context": display_capture.target_context.to_dict(),
    }


def _provider_catalog() -> dict[str, Any]:
    from ida_pseudoforge.models.provider_registry import (
        PROVIDER_ORDER,
        provider_defaults,
        provider_label,
        provider_model_options,
        provider_requires_api_key,
        provider_uses_cli_settings,
        provider_uses_http_settings,
    )

    providers = []
    for provider in PROVIDER_ORDER:
        defaults = provider_defaults(provider)
        providers.append(
            {
                "id": provider,
                "label": provider_label(provider),
                "default_base_url": defaults.base_url,
                "default_model": defaults.model,
                "default_command_template": defaults.command_template,
                "requires_api_key": provider_requires_api_key(provider),
                "uses_http_settings": provider_uses_http_settings(provider),
                "uses_cli_settings": provider_uses_cli_settings(provider),
                "models": list(provider_model_options(provider)),
            }
        )
    return {"ok": True, "command": "provider_catalog", "providers": providers}


def _discover_models(request: dict[str, Any]) -> dict[str, Any]:
    from ida_pseudoforge.models.model_discovery import discover_provider_models

    result = discover_provider_models(
        provider=str(request.get("provider", "openai_compatible")),
        base_url=str(request.get("base_url", "")),
        api_key=str(request.get("api_key", "")),
        timeout_seconds=max(5, min(60, int(request.get("timeout_seconds", 15) or 15))),
    )
    return {
        "ok": True,
        "command": "discover_models",
        "models": result.models,
        "source": result.source,
        "warning": result.warning,
    }


def _settings_status(request: dict[str, Any]) -> dict[str, Any]:
    from ida_pseudoforge.core.capture import build_target_context
    from ida_pseudoforge.profiles.loader import (
        active_domain_pack_ids,
        active_domain_pack_manifests,
        active_profile_manifests,
        active_profile_names,
        active_profile_root,
        available_domain_identity_profile_manifests,
        available_domain_identity_profile_names,
        configure_profile_dir,
        profile_load_warnings,
    )
    from ida_pseudoforge.version import VERSION

    profile_dir = str(request.get("profile_dir", ""))
    configure_profile_dir(profile_dir)
    source_path = str(request.get("source_path", "") or "")
    profile_context = dict(request.get("profile_context", {}) or {})
    target_context = build_target_context(
        source_path,
        profile_context,
        profile_root=active_profile_root(),
        active_domain_packs=active_domain_pack_ids(),
        call_names=[],
        function_name="",
        domain_pack_manifests=active_domain_pack_manifests(),
    )
    return {
        "ok": True,
        "command": "settings_status",
        "pseudoforge_version": VERSION,
        "profile_root": active_profile_root(),
        "active_profiles": active_profile_names(),
        "profile_manifests": active_profile_manifests(),
        "profile_warnings": profile_load_warnings(),
        "available_domain_packs": available_domain_identity_profile_names(),
        "available_domain_pack_manifests": available_domain_identity_profile_manifests(),
        "target_context": target_context.to_dict(),
    }


def _list_forge(request: dict[str, Any]) -> dict[str, Any]:
    from ida_pseudoforge.core.forge_store import parse_forge_function_sections

    path = Path(str(request.get("path", "")))
    text = path.read_text(encoding="utf-8", errors="replace")
    return {
        "ok": True,
        "command": "list_forge",
        "path": str(path),
        "sections": [asdict(item) for item in parse_forge_function_sections(text)],
    }


def _dispatch(request: dict[str, Any]) -> dict[str, Any]:
    command = str(request.get("command", "analyze"))
    if command == "analyze":
        return _analyze(request)
    if command == "list_forge":
        return _list_forge(request)
    if command == "provider_catalog":
        return _provider_catalog()
    if command == "discover_models":
        return _discover_models(request)
    if command == "settings_status":
        return _settings_status(request)
    if command == "ping":
        from ida_pseudoforge.version import VERSION

        return {
            "ok": True,
            "command": "ping",
            "pseudoforge_version": VERSION,
            "adapter": "ghidra_high_pcode_v1",
            "python": sys.version.split()[0],
        }
    raise ValueError("unsupported command: %s" % command)


def main() -> int:
    try:
        request = json.load(sys.stdin)
        if not isinstance(request, dict):
            raise ValueError("request must be a JSON object")
        with redirect_stdout(sys.stderr):
            response = _dispatch(request)
    except Exception as exc:
        response = {
            "ok": False,
            "error": str(exc),
            "error_type": type(exc).__name__,
            "traceback": traceback.format_exc(),
        }
    sys.stdout.write(json.dumps(response, ensure_ascii=True, separators=(",", ":")))
    sys.stdout.write("\n")
    sys.stdout.flush()
    return 0 if response.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main())
