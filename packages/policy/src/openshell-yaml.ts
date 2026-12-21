import type { OpenShellPolicy } from './types.js';

/**
 * Compiles AETHERCLAW's validated JSON capability manifest into an authentic
 * NVIDIA OpenShell `version: 1` policy.yaml document (Landlock + process +
 * hot-reloadable binary-scoped network_policies).
 */
export function compileToOpenShellYaml(
  policy: OpenShellPolicy,
  options?: { binaryPath?: string; landlockCompatibility?: 'best_effort' | 'hard_requirement' }
): string {
  const binaryPath = options?.binaryPath ?? '/usr/local/bin/node';
  const landlockCompat = options?.landlockCompatibility ?? 'hard_requirement';

  const readOnly = ['/usr', '/lib', '/etc', '/proc'];
  const readWrite: string[] = [];

  for (const mount of policy.filesystem.mounts) {
    if (mount.mode === 'read-only') {
      readOnly.push(mount.path);
    } else {
      readWrite.push(mount.path);
    }
  }
  if (!readWrite.includes('/tmp')) readWrite.push('/tmp');

  const lines: string[] = [
    'version: 1',
    `# Compiled from AETHERCLAW policyId=${policy.policyId} (${policy.schemaVersion})`,
    '',
    'filesystem_policy:',
    '  include_workdir: true',
    '  read_only:',
    ...readOnly.map((p) => `    - ${p}`),
    '  read_write:',
    ...readWrite.map((p) => `    - ${p}`),
    '',
    'landlock:',
    `  compatibility: ${landlockCompat}`,
    '',
    'process:',
    '  run_as_user: sandbox',
    '  run_as_group: sandbox',
    '',
    'network_policies:',
  ];

  for (const rule of policy.egress.allowlist) {
    const safeKey = rule.id.replace(/[^a-z0-9_]/gi, '_').toLowerCase();
    const readOnlyOnly = rule.methods.every((m) => m === 'GET' || m === 'HEAD');
    lines.push(`  ${safeKey}:`);
    lines.push(`    name: ${rule.id}`);
    lines.push('    endpoints:');
    lines.push(`      - host: ${rule.host}`);
    lines.push(`        port: ${rule.port}`);
    lines.push('        protocol: rest');
    if (rule.protocol !== 'https') {
      lines.push('        tls: skip');
    }
    lines.push('        enforcement: enforce');
    lines.push(`        access: ${readOnlyOnly ? 'read-only' : 'read-write'}`);
    lines.push('    binaries:');
    lines.push(`      - path: ${binaryPath}`);
    lines.push('');
  }

  return lines.join('\n');
}
