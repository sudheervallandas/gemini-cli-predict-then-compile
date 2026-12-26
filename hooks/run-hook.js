#!/usr/bin/env node
// Launcher for the Predict-then-Compile BeforeTool hook.
//
// Gemini CLI treats a hook that exits with anything other than 0 or 2, prints
// nothing, or cannot be started as a non-fatal warning and runs the tool
// anyway. This launcher makes sure every failure still ends in a deny: it runs
// the Python hook, checks that the answer is a JSON object with a known
// decision, and otherwise prints a deny decision itself.

'use strict';

const { spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const HOOK = path.join(__dirname, 'gemini_hook.py');
// Total time for all Python attempts. Kept well under the 20 s timeout in
// hooks.json, because a hook that Gemini CLI times out does not block the tool.
const BUDGET_MS = 15000;
const RETRY_FLAG = '_ptc_try_next_python';

function denial(reason) {
  return { decision: 'deny', reason: 'predict-then-compile: ' + reason };
}

function candidates() {
  let configured = (process.env.PTC_GEMINI_PYTHON || '').trim();
  // The setting is not run through a shell, so expand "~" here.
  if (configured === '~' || configured.startsWith('~/') || configured.startsWith('~\\')) {
    configured = path.join(os.homedir(), configured.slice(1));
  }
  if (configured) return [[configured, []]];
  // On Windows, "python" is often the Microsoft Store stub, so the py launcher goes first.
  if (process.platform === 'win32') return [['py', ['-3']], ['python', []], ['python3', []]];
  return [['python3', []], ['python', []]];
}

// The Python hook's answer, reduced to the fields Gemini CLI needs, or null.
function parseResponse(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (err) {
    return null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
  const reason = typeof parsed.reason === 'string' && parsed.reason ? parsed.reason : 'predict-then-compile: denied';
  if (parsed.decision === 'allow') return { response: { decision: 'allow' } };
  if (parsed.decision === 'ask') {
    const response = { decision: 'ask', reason };
    if (typeof parsed.systemMessage === 'string') response.systemMessage = parsed.systemMessage;
    return { response };
  }
  if (parsed.decision === 'deny' || parsed.decision === 'block') {
    return { response: { decision: 'deny', reason }, retry: parsed[RETRY_FLAG] === true };
  }
  return null;
}

// Read all of stdin. readFileSync(0) can fail with EAGAIN when stdin is a
// non-blocking pipe, and some Windows pipes end with an EOF error.
function readStdin() {
  const chunks = [];
  const buffer = Buffer.alloc(65536);
  const pause = new Int32Array(new SharedArrayBuffer(4));
  const giveUp = Date.now() + 5000;
  for (;;) {
    let n;
    try {
      n = fs.readSync(0, buffer, 0, buffer.length, null);
    } catch (err) {
      if (err.code === 'EAGAIN') {
        if (Date.now() > giveUp) throw err;
        Atomics.wait(pause, 0, 0, 10);
        continue;
      }
      if (err.code === 'EOF') break;
      throw err;
    }
    if (n === 0) break;
    chunks.push(Buffer.from(buffer.subarray(0, n)));
  }
  return Buffer.concat(chunks);
}

function lastLine(buffer) {
  const lines = (buffer || '').toString().trim().split(/\r?\n/);
  return lines[lines.length - 1].slice(0, 300);
}

function run() {
  let input;
  try {
    input = readStdin();
  } catch (err) {
    return denial('could not read the hook input (' + (err.code || err.message) + '), so the tool call was denied.');
  }
  const env = Object.assign({}, process.env, {
    PYTHONUTF8: '1',
    PYTHONIOENCODING: 'utf-8',
    PYTHONDONTWRITEBYTECODE: '1',
  });
  const deadline = Date.now() + BUDGET_MS;
  const problems = [];
  let fallback = null;
  for (const [cmd, args] of candidates()) {
    const timeout = deadline - Date.now();
    if (timeout <= 0) {
      problems.push('time ran out before trying ' + cmd);
      break;
    }
    const result = spawnSync(cmd, args.concat([HOOK]), {
      input,
      env,
      timeout,
      maxBuffer: 4 * 1024 * 1024,
      windowsHide: true,
    });
    if (result.error && result.error.code === 'ENOENT') {
      problems.push(cmd + ' not found');
      continue;
    }
    if (result.error) {
      // Timeouts and oversized output end here. Do not try another interpreter.
      return denial('the hook could not run with ' + cmd + ' (' + (result.error.code || result.error.message) +
        '), so the tool call was denied.');
    }
    const parsed = result.status === 0 ? parseResponse((result.stdout || '').toString().trim()) : null;
    if (parsed && !parsed.retry) return parsed.response;
    if (parsed && parsed.retry) {
      // This Python works but does not have the package. Another one might.
      fallback = fallback || parsed.response;
      problems.push(cmd + ' does not have predict-then-compile');
      continue;
    }
    const stderr = lastLine(result.stderr);
    problems.push(cmd + (result.status === 0 ? ' gave no valid decision' : ' exited with ' + (result.status === null ? result.signal : result.status)) +
      (stderr ? ': ' + stderr : ''));
  }
  if (fallback) return fallback;
  return denial('the hook did not return a decision (' + problems.join('; ') +
    '), so the tool call was denied. Check the extension\'s Python interpreter setting.');
}

let response;
try {
  response = run();
} catch (err) {
  response = denial('the launcher failed (' + (err && err.message) + '), so the tool call was denied.');
}
// No process.exit(): on Windows, pipe writes are asynchronous and exiting early can drop the answer.
process.stdout.write(JSON.stringify(response) + '\n');
process.exitCode = 0;
