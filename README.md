# predict-then-compile for Gemini CLI

A Gemini CLI extension that checks each tool call against a [Predict-then-Compile](https://github.com/sudheervallandas/predict-then-compile) policy before the tool runs. It uses a `BeforeTool` hook, so the check runs in the CLI itself and doesn't depend on the model following an instruction.

## What it does

Before Gemini CLI runs a tool, it sends the tool name and arguments to the hook. The hook turns the call into a risk record with the same rules the Claude Code, Cursor and Codex hooks in Predict-then-Compile use, applies a policy (the bundled `coding-agent-starter` unless you pick another), and answers:

- **Proceed**: allow. Gemini CLI's own approval settings still apply.
- **Abstain / Block** or **Propose Alternative**: deny. The reason names the policy, the rules that fired and what matched.
- **Request Human Approval** or **Seek Information**: deny by default, with a reason that tells the agent to explain to you what it wanted to do. Turn on the *Approval prompts* setting to get Gemini CLI's normal approval prompt instead.
- **Anything goes wrong** (package not installed, policy missing or invalid, bad input, no Python, Python hangs): deny. Gemini CLI runs the tool anyway when a hook crashes or prints nothing, so the hook always returns an explicit decision.

With the starter policy, `rm -rf`, piping a downloaded script into a shell, and reading `.env` files or SSH keys are blocked. `git push`, `npm publish`, plain `curl`, `sudo`, web fetches and searches, and MCP tools that delete or send things need your approval.

The starter policy is a starting point, not a finished security policy. Read it and change it to fit your work.

## Requirements

- Gemini CLI with hooks (on by default; `hooksConfig.enabled` in settings).
- Node.js on `PATH`. Gemini CLI runs on Node.js, so you already have it.
- Python 3.9 or newer with Predict-then-Compile installed:

```bash
pip install predict-then-compile
```

If you install it in a virtual environment, set the *Python interpreter* setting to that environment's Python. Otherwise every tool call is denied with a message saying the package isn't available.

## Install

```bash
gemini extensions install https://github.com/sudheervallandas/gemini-cli-predict-then-compile
```

or from a local checkout:

```bash
gemini extensions install /path/to/gemini-cli-predict-then-compile
```

Restart Gemini CLI afterwards. `/extensions list` should show the extension and `/hooks` the `predict-then-compile` hook.

## Settings

Gemini CLI asks for these when you install the extension. All three are optional. Change them later with `gemini extensions config predict-then-compile`.

| Setting | Environment variable | Meaning |
| --- | --- | --- |
| Policy file | `PTC_GEMINI_POLICY` | Path to your policy file (YAML or JSON). A relative path is read from the project directory. You can also give the name of a policy bundled with the package, such as `enterprise-strict-demo`. Empty means `policies/coding-agent-starter.yaml` from this extension. |
| Python interpreter | `PTC_GEMINI_PYTHON` | Python that has `predict-then-compile` installed, for example `~/venvs/ptc/bin/python` or `C:\venvs\ptc\Scripts\python.exe`. Empty means `python3`, then `python` from `PATH` (on Windows: `py -3`, `python`, `python3`). The first one that has the package is used. |
| Approval prompts | `PTC_GEMINI_ASK` | `1` to show Gemini CLI's approval prompt for Request Human Approval and Seek Information, instead of denying. Only use it for interactive sessions: a headless run (`gemini -p`) has nobody to answer the prompt. |

To write your own policy, start from the starter:

```bash
predict-then-compile audit-mcp --write-starter-policy my-policy.yaml
```

The [policy file reference](https://github.com/sudheervallandas/predict-then-compile/blob/main/docs/POLICY_FORMAT.md) covers the rule syntax.

## What the hook looks at

| Tool | Checked |
| --- | --- |
| `run_shell_command` | `command`: destructive deletes, remote scripts piped into a shell, force pushes, publishing and deploys, reading secret files, `sudo`, outbound network calls. `dir_path` is checked against the secret-file rules. |
| `read_file`, `write_file`, `replace` | `file_path` against the secret-file rules: `.env`, `id_rsa`, `id_ed25519`, `.ssh/`, `.aws/credentials`, `.netrc`, `.npmrc`, `.pypirc`, `credentials.json`. |
| `list_directory`, `glob`, `grep_search`, `read_many_files` | `dir_path`, the glob patterns (`pattern` for `glob`, `include_pattern`, `include`), and each pattern joined to `dir_path`. Windows backslashes are treated as slashes. |
| `web_fetch`, `google_web_search` | Treated as an outbound network call (severity 3). |
| MCP tools | Recognised from `mcp_context` or the `mcp_` name prefix. Tools that delete, or that send, post, publish, pay or share, are severity 4. Path and command arguments are checked too. |
| Anything else | Nothing matches, so the policy's default decides. |

A built-in tool call with an argument of the wrong type (a list where Gemini CLI expects a command string, for example) is denied rather than guessed at.

## Try it by hand

```bash
echo '{"hook_event_name":"BeforeTool","tool_name":"run_shell_command","tool_input":{"command":"rm -rf build"}}' | node hooks/run-hook.js
```

```json
{"decision":"deny","reason":"predict-then-compile [coding-agent-starter]: Abstain / Block (rules: destructive_severity_5; matched: destructive delete or disk write)."}
```

## Limits

- The hook only adds checks. An allow never approves anything Gemini CLI would otherwise ask about or block.
- Matching is pattern-based. A risky command written in an unusual way can slip past, so keep Gemini CLI's approval mode on for anything that matters.
- The launcher gives Python 15 seconds in total and denies after that. If `node` itself can't start, or the whole hook passes its 20-second timeout, Gemini CLI only shows a warning and runs the tool.

## Tests

```bash
pip install pytest predict-then-compile
python3 -m pytest -q tests
```

The tests feed real `BeforeTool` events to the launcher and the Python hook, against the installed `predict-then-compile` package. They cover allowed and denied calls, every argument the hook reads, MCP tools, approval prompts, custom policies, UTF-8 input, interpreter fallback, timeouts, and the fail-closed paths. A few use POSIX shell scripts as fake interpreters and are skipped on Windows.

## License

Apache-2.0. See [LICENSE](LICENSE).
