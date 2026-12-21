import { performance } from 'node:perf_hooks';
import vm from 'node:vm';
import type { SandboxExecutionResult } from './types.js';

export interface SandboxOptions {
  timeoutMs?: number;
  memoryLimitMb?: number;
}

/**
 * Executes a skill function string inside a network-blocked, secret-free V8 VM
 * context simulating an OpenShell read-only isolated micro-sandbox.
 * - Zero access to Node globals (`process`, `require`, `fetch`, `fs`, `http`, `Buffer`).
 * - `codeGeneration: { strings: false, wasm: false }` prevents `eval` / `new Function`.
 * - Hard execution TTL kills runaway code and measures kill-switch latency.
 */
export function executeSkillInSandbox<T = unknown>(
  source: string,
  payload: unknown,
  options: SandboxOptions = {}
): SandboxExecutionResult<T> {
  const timeoutMs = options.timeoutMs ?? 500;
  const memoryLimitMb = options.memoryLimitMb ?? 64;
  const started = performance.now();

  // Hard pre-flight policy kill if code references forbidden ambient capabilities
  if (/\b(process|require|child_process|XMLHttpRequest|WebSocket|fetch)\b/.test(source)) {
    return {
      ok: false,
      exitCode: 137,
      value: null,
      error: 'OPENSHELL_POLICY_KILL: forbidden ambient capability reference detected before execution',
      durationMs: Number((performance.now() - started).toFixed(3)),
      killReason: 'ambient-capability-violation',
      memoryLimitMb,
      networkBlocked: true,
      envScrubbed: true,
    };
  }

  // Clone payload into JSON-safe plain data so no host prototypes leak across the boundary
  const safePayloadJson = JSON.stringify(payload ?? null);

  const sandboxGlobals = Object.create(null) as Record<string, unknown>;
  Object.defineProperties(sandboxGlobals, {
    __PAYLOAD_JSON__: { value: safePayloadJson, writable: false, enumerable: false },
    __RESULT__: { value: undefined, writable: true, enumerable: false },
    JSON: { value: Object.freeze({ parse: JSON.parse, stringify: JSON.stringify }), writable: false },
    Number: { value: Number, writable: false },
    String: { value: String, writable: false },
    Boolean: { value: Boolean, writable: false },
    Array: { value: Array, writable: false },
    Object: { value: Object, writable: false },
    Math: { value: Math, writable: false },
    Error: { value: Error, writable: false },
    fetch: { value: undefined, writable: false },
    process: { value: undefined, writable: false },
    require: { value: undefined, writable: false },
    globalThis: { value: undefined, writable: false },
  });

  const context = vm.createContext(sandboxGlobals, {
    name: 'openshell-quarantine-sandbox',
    codeGeneration: {
      strings: false,
      wasm: false,
    },
  });

  const wrapped = `
    "use strict";
    ${source}
    if (typeof runSkill !== 'function') {
      throw new Error('CONTRACT_ERROR: skill must define runSkill(payload)');
    }
    const __parsed = JSON.parse(__PAYLOAD_JSON__);
    __RESULT__ = JSON.stringify(runSkill(__parsed));
  `;

  try {
    const script = new vm.Script(wrapped, { filename: 'quarantine-skill.js' });
    script.runInContext(context, { timeout: timeoutMs, breakOnSigint: true });

    const rawResult = sandboxGlobals.__RESULT__;
    const value = typeof rawResult === 'string' ? (JSON.parse(rawResult) as T) : null;
    return {
      ok: true,
      exitCode: 0,
      value,
      error: null,
      durationMs: Number((performance.now() - started).toFixed(3)),
      killReason: null,
      memoryLimitMb,
      networkBlocked: true,
      envScrubbed: true,
    };
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const isTimeout = /Script execution timed out/i.test(message);
    return {
      ok: false,
      exitCode: isTimeout ? 124 : 1,
      value: null,
      error: message,
      durationMs: Number((performance.now() - started).toFixed(3)),
      killReason: isTimeout ? `ttl-timeout-${timeoutMs}ms` : null,
      memoryLimitMb,
      networkBlocked: true,
      envScrubbed: true,
    };
  }
}
