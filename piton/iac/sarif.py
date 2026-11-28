"""
OASIS SARIF v2.1.0 formatter for Piton (`--format sarif`).

Produces GitHub Code Scanning-compatible SARIF reports for:
- `piton scan --format sarif` (coding-agent hooks, VS Code tasks, MCP configs, rules)
- `piton lock --diff --format sarif` (MCP split-hash drift, tool shadowing, Day-1 poisoning)

Compatible with `github/codeql-action/upload-sarif@v3` for native PR annotations
in the GitHub Security tab.
"""

from pathlib import Path
from typing import Any, Dict, List, Optional

from piton import __version__
from piton.iac.agent_config_lint import AgentConfigScanResult
from piton.iac.lockfile import DriftAction, LockVerificationResult
from piton.iac.poisoning_lint import LintSeverity, PoisoningFinding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
PITON_INFO_URI = "https://www.gaussianlabs.dev"


def _severity_to_sarif(severity: LintSeverity) -> tuple[str, str]:
    if severity == LintSeverity.CRITICAL:
        return "error", "9.5"
    if severity == LintSeverity.HIGH:
        return "error", "7.5"
    return "warning", "5.0"


def _normalize_artifact_uri(raw_path: str, fallback: str = "piton.lock") -> str:
    cleaned = (raw_path or "").strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    cleaned = cleaned.lstrip("/")
    if not cleaned or "://" in cleaned or cleaned.startswith(".."):
        return fallback
    return cleaned


def _build_sarif_envelope(rules: Dict[str, Dict[str, Any]], results: List[Dict[str, Any]]) -> Dict[str, Any]:
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Piton",
                        "semanticVersion": __version__,
                        "informationUri": PITON_INFO_URI,
                        "rules": list(rules.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _register_rule(
    rules: Dict[str, Dict[str, Any]],
    rule_id: str,
    short_text: str,
    level: str,
    security_severity: str,
    tags: Optional[List[str]] = None,
) -> None:
    if rule_id in rules:
        return
    rules[rule_id] = {
        "id": rule_id,
        "name": rule_id,
        "shortDescription": {"text": short_text},
        "defaultConfiguration": {"level": level},
        "properties": {
            "security-severity": security_severity,
            "tags": tags or ["security", "ai-agent", "supply-chain"],
        },
    }


def findings_to_sarif(
    findings: List[PoisoningFinding],
    default_uri: str = ".mcp.json",
) -> Dict[str, Any]:
    """Converts a list of `PoisoningFinding` objects into a SARIF v2.1.0 document."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []

    for f in findings:
        level, sec_sev = _severity_to_sarif(f.severity)
        _register_rule(
            rules,
            rule_id=f.rule_id,
            short_text=f.message,
            level=level,
            security_severity=sec_sev,
        )

        # Agent config findings place the relative file path in `tool_name`
        looks_like_file = (
            f.server_name in ("agent-config", "agent-rules", "mcp-config")
            or "/" in f.tool_name
            or "." in f.tool_name
        )
        uri = _normalize_artifact_uri(f.tool_name if looks_like_file else default_uri, fallback=default_uri)

        msg = f"[{f.severity.value.upper()}] {f.message}"
        if f.field_path:
            msg += f" (location: {f.field_path})"
        if f.matched_snippet:
            msg += f" — snippet: {f.matched_snippet}"

        results.append(
            {
                "ruleId": f.rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "server_name": f.server_name,
                    "field_path": f.field_path,
                    "piton_severity": f.severity.value,
                },
            }
        )

    return _build_sarif_envelope(rules, results)


def agent_scan_to_sarif(scan_result: AgentConfigScanResult) -> Dict[str, Any]:
    """Converts `piton scan` output into an OASIS SARIF v2.1.0 payload."""
    return findings_to_sarif(scan_result.findings, default_uri=".claude/settings.json")


def lockfile_diff_to_sarif(
    diff_result: LockVerificationResult,
    lockfile_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """Converts `piton lock --diff` drifts into an OASIS SARIF v2.1.0 payload."""
    rules: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    lock_uri = _normalize_artifact_uri(str(lockfile_path.name) if lockfile_path else "piton.lock", fallback="piton.lock")

    for d in diff_result.drifts:
        rule_id = f"PITON_LOCK_{d.kind.value.upper()}"
        is_block = d.action == DriftAction.BLOCK
        level = "error" if is_block else "warning"
        sec_sev = "9.0" if is_block else "4.5"

        _register_rule(
            rules,
            rule_id=rule_id,
            short_text=f"MCP lockfile integrity drift: {d.kind.value}",
            level=level,
            security_severity=sec_sev,
            tags=["security", "mcp", "lockfile", "supply-chain"],
        )

        # If DAY1_POISONING came from an agent config file, point directly at that file
        uri = lock_uri
        if d.server_name in ("agent-config", "agent-rules", "mcp-config") and d.tool_name:
            uri = _normalize_artifact_uri(d.tool_name, fallback=lock_uri)

        msg = f"[{d.action.value.upper()}] {d.server_name}.{d.tool_name}: {d.message}"
        results.append(
            {
                "ruleId": rule_id,
                "level": level,
                "message": {"text": msg},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "properties": {
                    "server_name": d.server_name,
                    "tool_name": d.tool_name,
                    "drift_kind": d.kind.value,
                    "drift_action": d.action.value,
                    "expected_sha256": d.expected_sha256 or "",
                    "observed_sha256": d.observed_sha256 or "",
                },
            }
        )

    return _build_sarif_envelope(rules, results)
