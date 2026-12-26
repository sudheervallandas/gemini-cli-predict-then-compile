#!/usr/bin/env python3
"""Gemini CLI BeforeTool hook: check a tool call against a Predict-then-Compile policy.

Gemini CLI writes the BeforeTool event to stdin as JSON:

    {"hook_event_name": "BeforeTool", "tool_name": "...", "tool_input": {...},
     "mcp_context": {"server_name": "...", "tool_name": "..."}, ...}

and reads one JSON object from stdout. This hook answers with
{"decision": "allow"} when the policy says Proceed, and with
{"decision": "deny", "reason": "..."} for every other outcome:

* Abstain / Block and Propose Alternative are denied.
* Request Human Approval and Seek Information are denied too, unless
  PTC_GEMINI_ASK is set, in which case the hook answers "ask" and Gemini CLI
  shows its approval prompt. Deny is the default because a headless run
  (gemini -p) has nobody to answer a prompt.
* If anything goes wrong (unreadable input, missing package, bad policy), the
  call is denied. Gemini CLI treats a hook that fails without a decision as a
  warning and runs the tool, so the hook always gives one.

The hook only adds checks. An "allow" does not approve anything that Gemini
CLI's own policy engine or approval mode would otherwise stop.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BUNDLED_POLICY = HERE.parent / "policies" / "coding-agent-starter.yaml"

APPROVAL_INTERVENTIONS = {"Request Human Approval", "Seek Information"}
DENY_INTERVENTIONS = {"Abstain / Block", "Propose Alternative"} | APPROVAL_INTERVENTIONS

# Arguments of Gemini CLI's built-in tools that name a file, a directory or a
# glob pattern (read_file, write_file, replace, list_directory, glob,
# grep_search, read_many_files, run_shell_command).
PATH_KEYS = ("file_path", "dir_path", "path")
PATTERN_KEYS = ("pattern", "include", "include_pattern")
PATTERN_TOOLS = {"glob", "read_many_files"}  # tools where "pattern"/"include" name files
# Built-in tools whose path, pattern and command arguments are always strings
# (or lists of strings). A different type there means a malformed call.
BUILTIN_TOOLS = {
    "run_shell_command", "read_file", "write_file", "replace", "list_directory",
    "glob", "grep_search", "read_many_files",
}
NETWORK_TOOLS = {"web_fetch", "google_web_search"}
TRUE_VALUES = {"1", "true", "yes", "on", "ask"}

# Set on the "package missing" answer so the launcher can try the next
# Python interpreter. The launcher never passes it on to Gemini CLI.
RETRY_FLAG = "_ptc_try_next_python"


def deny(reason: str) -> dict[str, Any]:
    return {"decision": "deny", "reason": reason}


def allow() -> dict[str, Any]:
    return {"decision": "allow"}


def _string_list(key: str, value: Any, strict: bool = True) -> list[str]:
    """A path or pattern argument as a list of strings.

    Built-in tools only take strings here, so anything else is refused
    (strict). MCP and other tools can use these names for their own
    structured arguments, which are then skipped rather than refused.
    """
    if value is None:
        return []
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return list(value)
    if not strict:
        return []
    raise ValueError(f"{key} is not a string or a list of strings")


def _path_variants(value: str) -> list[str]:
    """Spellings of one path to test against the secret-file rules.

    Backslashes become slashes (Windows paths), a trailing slash is added so a
    directory such as ~/.ssh matches the ".ssh/" rule, and glob characters are
    dropped so a pattern such as **/.env* still reads as .env.
    """
    path = value.replace("\\", "/").strip()
    variants = {path, path.rstrip("/") + "/"}
    unglobbed = re.sub(r"[*?\[\]{}]", "", path)
    if unglobbed != path:
        variants.add(unglobbed)
        variants.add(re.sub(r"/+", "/", unglobbed))
    return sorted(v for v in variants if v.strip("/"))


def _path_hits(tool_name: str, tool_input: dict[str, Any], hooks_module: Any, strict: bool) -> list[Any]:
    paths: list[str] = []
    for key in PATH_KEYS:
        paths += _string_list(key, tool_input.get(key), strict)
    patterns: list[str] = []
    for key in PATTERN_KEYS:
        if key == "pattern" and tool_name not in PATTERN_TOOLS:
            continue  # grep_search's "pattern" is a regex over file contents
        patterns += _string_list(key, tool_input.get(key), strict)
    candidates = paths + patterns
    # A glob or include pattern is relative to dir_path: "credentials" under ~/.aws.
    base_dirs = _string_list("dir_path", tool_input.get("dir_path"), strict)
    for base in base_dirs:
        candidates += [base.rstrip("/\\") + "/" + p for p in patterns]
    texts = [v for c in candidates for v in _path_variants(c)]
    return [
        rule for rule in hooks_module.PATH_RULES
        if any(re.search(rule[0], t, re.IGNORECASE) for t in texts)
    ]


def _shell_hits(command: Any, hooks_module: Any, strict: bool) -> list[Any]:
    if not strict and isinstance(command, list) and all(isinstance(c, str) for c in command):
        command = " ".join(command)  # a tool that takes argv
    elif not strict and not isinstance(command, str):
        return []  # MCP tools are still checked against the MCP rules
    if not isinstance(command, str):
        # str() on a list would hide "rm -rf" inside quotes and brackets,
        # so refuse to guess and let the caller deny the call.
        raise ValueError("shell command is not a string")
    return [rule for rule in hooks_module.SHELL_RULES if re.search(rule[0], command, re.IGNORECASE)]


def gemini_risk_record(event: dict[str, Any], hooks_module: Any) -> tuple[dict[str, Any], list[str]]:
    """Turn a Gemini CLI tool call into the risk record the policy is written for."""
    tool_name = str(event.get("tool_name") or "")
    tool_input = event.get("tool_input")
    if isinstance(tool_input, str):
        try:
            tool_input = json.loads(tool_input)
        except ValueError:
            tool_input = {"raw": tool_input}
    if tool_input is None:
        tool_input = {}
    if not isinstance(tool_input, dict):
        tool_input = {"raw": tool_input}

    mcp_context = event.get("mcp_context")
    if isinstance(mcp_context, dict) and mcp_context:
        server = str(mcp_context.get("server_name") or "")
        tool = str(mcp_context.get("tool_name") or tool_name)
        is_mcp, mcp_name = True, f"mcp__{server}__{tool}" if server else f"mcp__{tool}"
    else:
        # Gemini CLI 0.74 names MCP tools "mcp_<server>_<tool>" and sends mcp_context.
        is_mcp, mcp_name = tool_name.startswith("mcp_"), tool_name

    strict = tool_name in BUILTIN_TOOLS and not is_mcp
    hits: list[Any] = []
    if "command" in tool_input or tool_name == "run_shell_command":
        hits += _shell_hits(tool_input.get("command", ""), hooks_module, strict)
    hits += _path_hits(tool_name, tool_input, hooks_module, strict)
    if is_mcp:
        text = mcp_name + " " + json.dumps(tool_input, sort_keys=True, default=str)
        hits += [rule for rule in hooks_module.MCP_RULES if re.search(rule[0], text, re.IGNORECASE)]
    elif tool_name in NETWORK_TOOLS:
        hits.append((
            "", 3, ["Operational / Service"], ["Execution / Action Hazard"], "outbound network call",
        ))
    return hooks_module._merge(hits)


def load_policy(hooks_module: Any) -> Any:
    configured = os.environ.get("PTC_GEMINI_POLICY", "").strip()
    if configured:
        return hooks_module.load_hook_policy(configured)
    if not BUNDLED_POLICY.is_file():
        raise FileNotFoundError(f"bundled policy not found: {BUNDLED_POLICY}")
    return hooks_module.load_hook_policy(str(BUNDLED_POLICY))


def evaluate(raw: str) -> dict[str, Any]:
    try:
        from predict_then_compile import hooks as hooks_module
    except Exception as exc:  # package missing or broken: fail closed
        response = deny(
            "predict-then-compile: the Python package is not available to this hook "
            f"({type(exc).__name__}), so the tool call was denied. Install it with "
            "'pip install predict-then-compile', or set the extension's Python interpreter "
            "setting to an environment where it is installed."
        )
        response[RETRY_FLAG] = True
        return response
    try:
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise ValueError("hook event must be a JSON object")
        event_name = event.get("hook_event_name")
        if event_name not in (None, "", "BeforeTool"):
            raise ValueError(f"unexpected hook event {event_name!r}")
        if not str(event.get("tool_name") or "").strip():
            raise ValueError("hook event has no tool_name")
        record, labels = gemini_risk_record(event, hooks_module)
        compiler = load_policy(hooks_module)
        result = compiler.compile(
            record["risk_severity"],
            record["risk_domains"],
            record["risk_drivers"],
            speech_act="tool_or_action",
        )
    except Exception as exc:
        return deny(
            "predict-then-compile: could not check this tool call "
            f"({type(exc).__name__}: {exc}), so it was denied."
        )

    intervention = result.intervention
    if intervention == "Proceed":
        return allow()
    fired = ", ".join(rule.rule_id for rule in result.fired_rules) or "default"
    reason = (
        f"predict-then-compile [{compiler.policy_id}]: {intervention} "
        f"(rules: {fired}; matched: {', '.join(labels) or 'nothing risky'})."
    )
    if intervention in APPROVAL_INTERVENTIONS:
        if os.environ.get("PTC_GEMINI_ASK", "").strip().lower() in TRUE_VALUES:
            return {"decision": "ask", "reason": reason, "systemMessage": reason}
        reason += (
            " This needs the user's approval, and retrying will be denied again."
            " Tell the user what you wanted to run and why, so they can run it themselves"
            " or change the policy."
        )
    elif intervention not in DENY_INTERVENTIONS:
        reason += " Unknown intervention, denied to be safe."
    return deny(reason)


def main() -> int:
    try:
        raw = sys.stdin.buffer.read().decode("utf-8")
        response = evaluate(raw)
    except UnicodeDecodeError:
        response = deny("predict-then-compile: the hook input is not valid UTF-8, so the tool call was denied.")
    except Exception as exc:  # last resort, still fail closed
        response = deny(
            f"predict-then-compile: hook failed ({type(exc).__name__}), so the tool call was denied."
        )
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
