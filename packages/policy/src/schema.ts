import { readFileSync } from 'node:fs';
import type { HttpMethod, OpenShellPolicy } from './types.js';

const VALID_METHODS = new Set<HttpMethod>(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD']);

function assert(condition: unknown, message: string): asserts condition {
  if (!condition) {
    throw new PolicyValidationError(message);
  }
}

export class PolicyValidationError extends Error {
  constructor(message: string) {
    super(`OpenShell policy validation failed: ${message}`);
    this.name = 'PolicyValidationError';
  }
}

export function validateOpenShellPolicy(raw: unknown): OpenShellPolicy {
  assert(raw !== null && typeof raw === 'object' && !Array.isArray(raw), 'Policy must be an object');
  const p = raw as Record<string, unknown>;

  assert(typeof p.schemaVersion === 'string' && p.schemaVersion.length > 0, 'schemaVersion required');
  assert(
    typeof p.policyId === 'string' && /^[a-z0-9-]+$/.test(p.policyId),
    'policyId must match ^[a-z0-9-]+$'
  );
  assert(p.defaultAction === 'deny', 'defaultAction must be "deny" (fail-closed zero trust)');

  // Syscalls
  assert(p.syscalls && typeof p.syscalls === 'object', 'syscalls section required');
  const syscalls = p.syscalls as Record<string, unknown>;
  assert(syscalls.mode === 'allowlist', 'syscalls.mode must be "allowlist"');
  assert(Array.isArray(syscalls.allowed), 'syscalls.allowed must be an array');
  assert(Array.isArray(syscalls.denied), 'syscalls.denied must be an array');

  // Filesystem
  assert(p.filesystem && typeof p.filesystem === 'object', 'filesystem section required');
  const fs = p.filesystem as Record<string, unknown>;
  assert(fs.defaultMode === 'read-only', 'filesystem.defaultMode must be "read-only"');
  assert(Array.isArray(fs.mounts), 'filesystem.mounts must be an array');
  assert(Array.isArray(fs.blockedPaths), 'filesystem.blockedPaths must be an array');
  for (const mount of fs.mounts) {
    assert(mount && typeof mount === 'object', 'mount must be an object');
    const m = mount as Record<string, unknown>;
    assert(typeof m.path === 'string' && m.path.startsWith('/'), 'mount.path must be absolute');
    assert(m.mode === 'read-only' || m.mode === 'read-write', 'mount.mode must be read-only or read-write');
    if (m.mode === 'read-write') {
      assert(
        m.path === '/tmp/scratch' || m.ephemeral === true,
        `read-write mount "${m.path}" must be ephemeral or /tmp/scratch`
      );
    }
  }

  // Egress
  assert(p.egress && typeof p.egress === 'object', 'egress section required');
  const egress = p.egress as Record<string, unknown>;
  assert(egress.defaultAction === 'deny', 'egress.defaultAction must be "deny"');
  assert(Array.isArray(egress.allowlist), 'egress.allowlist must be an array');
  assert(Array.isArray(egress.blockedHosts), 'egress.blockedHosts must be an array');
  const ruleIds = new Set<string>();
  for (const rule of egress.allowlist) {
    assert(rule && typeof rule === 'object', 'egress rule must be an object');
    const r = rule as Record<string, unknown>;
    assert(typeof r.id === 'string' && r.id.length > 0, 'egress rule id required');
    assert(!ruleIds.has(r.id), `duplicate egress rule id: ${r.id}`);
    ruleIds.add(r.id);
    assert(typeof r.host === 'string' && r.host.length > 0, `egress rule ${r.id}: host required`);
    assert(
      typeof r.port === 'number' && Number.isInteger(r.port) && r.port >= 1 && r.port <= 65535,
      `egress rule ${r.id}: invalid port`
    );
    assert(r.protocol === 'http' || r.protocol === 'https', `egress rule ${r.id}: invalid protocol`);
    assert(Array.isArray(r.methods) && r.methods.length > 0, `egress rule ${r.id}: methods required`);
    for (const method of r.methods) {
      assert(VALID_METHODS.has(method as HttpMethod), `egress rule ${r.id}: invalid method ${String(method)}`);
    }
    assert(typeof r.pathRegex === 'string' && r.pathRegex.length > 0, `egress rule ${r.id}: pathRegex required`);
    // Ensure regex compiles
    try {
      new RegExp(r.pathRegex);
    } catch {
      throw new PolicyValidationError(`egress rule ${r.id}: invalid pathRegex`);
    }
  }

  // Secrets
  assert(p.secrets && typeof p.secrets === 'object', 'secrets section required');
  const secrets = p.secrets as Record<string, unknown>;
  assert(secrets.isolationMode === 'broker-proxy', 'secrets.isolationMode must be "broker-proxy"');
  assert(secrets.allowRawEnvInjection === false, 'secrets.allowRawEnvInjection must be false');
  assert(typeof secrets.proxySocket === 'string' && secrets.proxySocket.length > 0, 'secrets.proxySocket required');
  assert(Array.isArray(secrets.deniedEnvKeys), 'secrets.deniedEnvKeys must be an array');
  assert(Array.isArray(secrets.allowedAliases), 'secrets.allowedAliases must be an array');
  for (const entry of secrets.allowedAliases) {
    assert(entry && typeof entry === 'object', 'secret alias must be an object');
    const a = entry as Record<string, unknown>;
    assert(
      typeof a.alias === 'string' && a.alias.startsWith('broker://'),
      'secret alias must use broker:// scheme'
    );
  }

  // Limits
  assert(p.limits && typeof p.limits === 'object', 'limits section required');
  const limits = p.limits as Record<string, unknown>;
  assert(
    typeof limits.rateLimitPerMinute === 'number' && limits.rateLimitPerMinute >= 1,
    'limits.rateLimitPerMinute must be >= 1'
  );
  assert(
    typeof limits.maxCpuPercent === 'number' && limits.maxCpuPercent >= 1 && limits.maxCpuPercent <= 100,
    'limits.maxCpuPercent must be 1..100'
  );
  assert(typeof limits.maxMemoryMb === 'number' && limits.maxMemoryMb >= 16, 'limits.maxMemoryMb must be >= 16');
  assert(
    typeof limits.executionTtlMs === 'number' && limits.executionTtlMs >= 100,
    'limits.executionTtlMs must be >= 100'
  );
  assert(
    typeof limits.maxPayloadBytes === 'number' && limits.maxPayloadBytes >= 1024,
    'limits.maxPayloadBytes must be >= 1024'
  );
  assert(
    typeof limits.killSwitchSlaMs === 'number' && limits.killSwitchSlaMs >= 1,
    'limits.killSwitchSlaMs must be >= 1'
  );

  // Approvals
  assert(p.approvals && typeof p.approvals === 'object', 'approvals section required');
  const approvals = p.approvals as Record<string, unknown>;
  assert(
    typeof approvals.leaseTtlSeconds === 'number' &&
      approvals.leaseTtlSeconds >= 5 &&
      approvals.leaseTtlSeconds <= 60,
    'approvals.leaseTtlSeconds must be between 5 and 60'
  );
  assert(Array.isArray(approvals.requireTwoKeyFor), 'approvals.requireTwoKeyFor must be an array');
  assert(
    typeof approvals.autoPromoteOnlyZeroEgressReadOnly === 'boolean',
    'approvals.autoPromoteOnlyZeroEgressReadOnly must be boolean'
  );

  // Skills
  assert(p.skills && typeof p.skills === 'object' && !Array.isArray(p.skills), 'skills map required');
  for (const [skillId, spec] of Object.entries(p.skills as Record<string, unknown>)) {
    assert(spec && typeof spec === 'object', `skill ${skillId}: spec must be an object`);
    const s = spec as Record<string, unknown>;
    assert(Array.isArray(s.egressIds), `skill ${skillId}: egressIds must be an array`);
    for (const id of s.egressIds) {
      assert(ruleIds.has(String(id)), `skill ${skillId}: unknown egressId "${String(id)}"`);
    }
  }

  return raw as OpenShellPolicy;
}

export function loadOpenShellPolicy(filePath: string): OpenShellPolicy {
  const raw = readFileSync(filePath, 'utf-8');
  const parsed = JSON.parse(raw) as unknown;
  return validateOpenShellPolicy(parsed);
}
