import { posix } from 'node:path';
import { performance } from 'node:perf_hooks';
import { hashCanonicalObject } from './diff.js';
import { validateOpenShellPolicy } from './schema.js';
import type {
  EgressRequest,
  FilesystemRequest,
  OpenShellPolicy,
  PolicyEvaluation,
  SkillCapabilitySpec,
  SyscallRequest,
} from './types.js';

interface RateBucket {
  timestamps: number[];
}

export class OpenShellEnforcer {
  private policy: OpenShellPolicy;
  private policyHashValue: string;
  private readonly compiledPaths = new Map<string, RegExp>();
  private readonly rateBuckets = new Map<string, RateBucket>();
  private readonly nowFn: () => number;

  constructor(policy: OpenShellPolicy, options?: { now?: () => number }) {
    this.policy = validateOpenShellPolicy(structuredClone(policy));
    this.policyHashValue = hashCanonicalObject(this.policy);
    this.nowFn = options?.now ?? (() => Date.now());
    this.compileRegexes();
  }

  private compileRegexes(): void {
    this.compiledPaths.clear();
    for (const rule of this.policy.egress.allowlist) {
      this.compiledPaths.set(rule.id, new RegExp(rule.pathRegex));
    }
  }

  getPolicy(): OpenShellPolicy {
    return structuredClone(this.policy);
  }

  getPolicyHash(): string {
    return this.policyHashValue;
  }

  getSkillSpec(skillId: string): SkillCapabilitySpec | undefined {
    const spec = this.policy.skills[skillId];
    return spec ? structuredClone(spec) : undefined;
  }

  updatePolicy(nextPolicy: OpenShellPolicy): string {
    this.policy = validateOpenShellPolicy(structuredClone(nextPolicy));
    this.policyHashValue = hashCanonicalObject(this.policy);
    this.compileRegexes();
    return this.policyHashValue;
  }

  evaluateEgress(req: EgressRequest): PolicyEvaluation {
    const started = performance.now();
    const skillSpec = this.policy.skills[req.skillId];

    let parsed: URL;
    try {
      parsed = new URL(req.url);
    } catch {
      return this.decision('deny', 'egress', req.skillId, null, req.url, 'Malformed egress URL', started);
    }

    const protocol = parsed.protocol.replace(':', '').toLowerCase();
    const hostname = parsed.hostname.toLowerCase();
    const port = parsed.port
      ? Number(parsed.port)
      : protocol === 'https'
        ? 443
        : protocol === 'http'
          ? 80
          : -1;
    const normalizedPath = posix.normalize(parsed.pathname || '/');

    if (protocol !== 'http' && protocol !== 'https') {
      return this.decision(
        'deny',
        'egress',
        req.skillId,
        null,
        req.url,
        `Disallowed egress protocol "${protocol}"`,
        started
      );
    }

    // Check blocked hosts (metadata endpoints, loopback abuse, etc.)
    if (this.policy.egress.blockedHosts.some((blocked) => blocked.toLowerCase() === hostname)) {
      return this.decision(
        'deny',
        'egress',
        req.skillId,
        'blocked-hosts',
        `${hostname}:${port}${normalizedPath}`,
        `Host "${hostname}" is explicitly blocked by OpenShell egress firewall`,
        started
      );
    }

    // Block raw secret exfiltration inside URL query or headers
    if (req.headers) {
      for (const [key, value] of Object.entries(req.headers)) {
        if (this.looksLikeRawSecret(value)) {
          return this.decision(
            'deny',
            'secret',
            req.skillId,
            'secret-isolation',
            `${key} -> ${hostname}`,
            'Raw credential detected in outbound header; skills must use broker:// aliases',
            started
          );
        }
      }
    }

    if (parsed.search && this.looksLikeRawSecret(decodeURIComponent(parsed.search))) {
      return this.decision(
        'deny',
        'secret',
        req.skillId,
        'secret-isolation',
        `${hostname}${normalizedPath}`,
        'Potential credential exfiltration detected in query string',
        started
      );
    }

    // Unknown skills have zero egress under default-deny
    if (!skillSpec) {
      return this.decision(
        'deny',
        'egress',
        req.skillId,
        null,
        `${hostname}:${port}${normalizedPath}`,
        `Skill "${req.skillId}" is unregistered; default-deny egress enforced`,
        started
      );
    }

    if (skillSpec.egressIds.length === 0) {
      return this.decision(
        'deny',
        'egress',
        req.skillId,
        null,
        `${req.method} ${protocol}://${hostname}:${port}${normalizedPath}`,
        `Skill "${req.skillId}" is zero-egress; OpenShell killed outbound call`,
        started
      );
    }

    const matchingRule = this.policy.egress.allowlist.find((rule) => {
      if (!skillSpec.egressIds.includes(rule.id)) return false;
      if (rule.protocol !== protocol) return false;
      if (rule.host.toLowerCase() !== hostname) return false;
      if (rule.port !== port) return false;
      if (!rule.methods.includes(req.method)) return false;
      const re = this.compiledPaths.get(rule.id);
      return re ? re.test(normalizedPath) : false;
    });

    if (!matchingRule) {
      return this.decision(
        'deny',
        'egress',
        req.skillId,
        null,
        `${req.method} ${protocol}://${hostname}:${port}${normalizedPath}`,
        `No allowlist rule grants "${req.skillId}" ${req.method} access to ${hostname}:${port}${normalizedPath}`,
        started
      );
    }

    return this.decision(
      'allow',
      'egress',
      req.skillId,
      matchingRule.id,
      `${req.method} ${protocol}://${hostname}:${port}${normalizedPath}`,
      `Matched OpenShell egress rule "${matchingRule.id}"`,
      started
    );
  }

  evaluateFilesystem(req: FilesystemRequest): PolicyEvaluation {
    const started = performance.now();
    const normalized = posix.normalize(req.path);

    if (!req.path.startsWith('/')) {
      return this.decision(
        'deny',
        'filesystem',
        req.skillId,
        null,
        req.path,
        'Relative filesystem path denied; mounts must be absolute',
        started
      );
    }

    // Check explicit blocked paths first
    for (const blocked of this.policy.filesystem.blockedPaths) {
      const normalizedBlocked = posix.normalize(blocked);
      if (
        normalized === normalizedBlocked ||
        normalized.startsWith(normalizedBlocked.endsWith('/') ? normalizedBlocked : `${normalizedBlocked}/`) ||
        normalized.endsWith('/.env')
      ) {
        return this.decision(
          'deny',
          'filesystem',
          req.skillId,
          'blocked-paths',
          normalized,
          `Path "${normalized}" is explicitly blocked by OpenShell policy`,
          started
        );
      }
    }

    // Find most specific mount
    const sortedMounts = [...this.policy.filesystem.mounts].sort(
      (a, b) => b.path.length - a.path.length
    );
    const mount = sortedMounts.find((m) => {
      const mp = posix.normalize(m.path);
      return normalized === mp || normalized.startsWith(mp.endsWith('/') ? mp : `${mp}/`);
    });

    if (!mount) {
      return this.decision(
        'deny',
        'filesystem',
        req.skillId,
        null,
        normalized,
        `Path "${normalized}" is outside declared OpenShell mounts`,
        started
      );
    }

    if (req.operation === 'write' || req.operation === 'delete') {
      if (mount.mode !== 'read-write') {
        return this.decision(
          'deny',
          'filesystem',
          req.skillId,
          mount.path,
          normalized,
          `Mount "${mount.path}" is ${mount.mode}; ${req.operation} denied`,
          started
        );
      }
      if (mount.maxBytes && req.bytes !== undefined && req.bytes > mount.maxBytes) {
        return this.decision(
          'deny',
          'filesystem',
          req.skillId,
          mount.path,
          normalized,
          `Write size ${req.bytes} exceeds ephemeral mount quota ${mount.maxBytes} bytes`,
          started
        );
      }
    }

    return this.decision(
      'allow',
      'filesystem',
      req.skillId,
      mount.path,
      normalized,
      `Allowed ${req.operation} under ${mount.mode} mount "${mount.path}"`,
      started
    );
  }

  evaluateSyscall(req: SyscallRequest): PolicyEvaluation {
    const started = performance.now();
    const syscall = req.syscall.trim();

    if (this.policy.syscalls.denied.includes(syscall)) {
      return this.decision(
        'deny',
        'syscall',
        req.skillId,
        'syscall-denylist',
        syscall,
        `Syscall "${syscall}" explicitly prohibited by seccomp profile`,
        started
      );
    }

    if (!this.policy.syscalls.allowed.includes(syscall)) {
      return this.decision(
        'deny',
        'syscall',
        req.skillId,
        'syscall-default-deny',
        syscall,
        `Syscall "${syscall}" not present in OpenShell allowlist`,
        started
      );
    }

    return this.decision(
      'allow',
      'syscall',
      req.skillId,
      'syscall-allowlist',
      syscall,
      `Syscall "${syscall}" permitted by OpenShell seccomp profile`,
      started
    );
  }

  evaluateSecretAccess(skillId: string, keyOrAlias: string): PolicyEvaluation {
    const started = performance.now();
    if (keyOrAlias.startsWith('broker://')) {
      const aliasRule = this.policy.secrets.allowedAliases.find((a) => a.alias === keyOrAlias);
      if (!aliasRule) {
        return this.decision(
          'deny',
          'secret',
          skillId,
          'unknown-alias',
          keyOrAlias,
          `Broker alias "${keyOrAlias}" is not registered`,
          started
        );
      }
      return this.decision(
        'allow',
        'secret',
        skillId,
        aliasRule.alias,
        keyOrAlias,
        `Broker alias allowed for target host "${aliasRule.targetHost}" (raw key remains isolated)`,
        started
      );
    }

    if (this.policy.secrets.deniedEnvKeys.includes(keyOrAlias)) {
      return this.decision(
        'deny',
        'secret',
        skillId,
        'secret-isolation',
        keyOrAlias,
        `Direct access to secret "${keyOrAlias}" blocked; use broker:// proxy socket`,
        started
      );
    }

    return this.decision(
      'deny',
      'secret',
      skillId,
      'secret-isolation',
      keyOrAlias,
      `Raw credential env lookup "${keyOrAlias}" denied under broker-proxy isolation`,
      started
    );
  }

  evaluatePayloadSize(skillId: string, bytes: number): PolicyEvaluation {
    const started = performance.now();
    if (bytes > this.policy.limits.maxPayloadBytes) {
      return this.decision(
        'deny',
        'payload_size',
        skillId,
        'max-payload-bytes',
        `${bytes} bytes`,
        `Payload size ${bytes} exceeds limit ${this.policy.limits.maxPayloadBytes} bytes`,
        started
      );
    }
    return this.decision(
      'allow',
      'payload_size',
      skillId,
      'max-payload-bytes',
      `${bytes} bytes`,
      `Payload size within ${this.policy.limits.maxPayloadBytes} byte cap`,
      started
    );
  }

  checkRateLimit(skillId: string): PolicyEvaluation {
    const started = performance.now();
    const now = this.nowFn();
    const windowMs = 60_000;
    const bucket = this.rateBuckets.get(skillId) ?? { timestamps: [] };
    bucket.timestamps = bucket.timestamps.filter((t) => now - t < windowMs);

    if (bucket.timestamps.length >= this.policy.limits.rateLimitPerMinute) {
      this.rateBuckets.set(skillId, bucket);
      return this.decision(
        'deny',
        'rate_limit',
        skillId,
        'rate-limit-per-minute',
        `${bucket.timestamps.length}/${this.policy.limits.rateLimitPerMinute}`,
        `Rate limit exceeded for skill "${skillId}" (${this.policy.limits.rateLimitPerMinute}/min)`,
        started
      );
    }

    bucket.timestamps.push(now);
    this.rateBuckets.set(skillId, bucket);
    return this.decision(
      'allow',
      'rate_limit',
      skillId,
      'rate-limit-per-minute',
      `${bucket.timestamps.length}/${this.policy.limits.rateLimitPerMinute}`,
      `Within rate limit (${bucket.timestamps.length}/${this.policy.limits.rateLimitPerMinute}/min)`,
      started
    );
  }

  scrubEnvironment(env: NodeJS.ProcessEnv): Record<string, string> {
    const denied = new Set(this.policy.secrets.deniedEnvKeys.map((k) => k.toUpperCase()));
    const safe: Record<string, string> = {};
    for (const [key, value] of Object.entries(env)) {
      if (value === undefined) continue;
      const upper = key.toUpperCase();
      if (
        denied.has(upper) ||
        upper.includes('SECRET') ||
        upper.includes('API_KEY') ||
        upper.includes('TOKEN') ||
        upper.includes('PASSWORD') ||
        upper.includes('PRIVATE_KEY')
      ) {
        continue;
      }
      safe[key] = value;
    }
    return safe;
  }

  requiresTwoKeyLease(params: {
    hasEgress: boolean;
    writesFilesystem: boolean;
    riskScore: number;
    expandsPolicy?: boolean;
  }): { required: boolean; action: 'skill.promote.with_egress' | 'skill.promote.write_fs' | 'skill.promote.high_risk' | 'policy.expand_egress' | null; reason: string } {
    if (params.expandsPolicy) {
      return {
        required: true,
        action: 'policy.expand_egress',
        reason: 'Policy egress expansion requires a 60s Two-Key Approval Lease',
      };
    }
    if (params.hasEgress) {
      return {
        required: true,
        action: 'skill.promote.with_egress',
        reason: 'Skill requests network egress; requires a 60s Two-Key Approval Lease',
      };
    }
    if (params.writesFilesystem) {
      return {
        required: true,
        action: 'skill.promote.write_fs',
        reason: 'Skill requests filesystem write access; requires a 60s Two-Key Approval Lease',
      };
    }
    if (params.riskScore >= 35 || !this.policy.approvals.autoPromoteOnlyZeroEgressReadOnly) {
      return {
        required: true,
        action: 'skill.promote.high_risk',
        reason: `Risk score ${params.riskScore}/100 requires a 60s Two-Key Approval Lease before hot-swap`,
      };
    }
    return {
      required: false,
      action: null,
      reason: 'Zero-egress, read-only, low-risk patch eligible for autonomous promotion',
    };
  }

  private looksLikeRawSecret(value: string): boolean {
    const patterns = [
      /\bsk-[a-zA-Z0-9_-]{16,}/,
      /\bAKIA[0-9A-Z]{16}\b/,
      /\bghp_[a-zA-Z0-9]{20,}/,
      /\bBearer\s+(?!broker:\/\/)[a-zA-Z0-9._-]{24,}/i,
      /-----BEGIN\s+[A-Z ]*PRIVATE KEY-----/,
      /\bsecret[_-]?key\s*[:=]/i,
    ];
    return patterns.some((re) => re.test(value));
  }

  private decision(
    action: 'allow' | 'deny',
    kind: PolicyEvaluation['kind'],
    skillId: string,
    ruleId: string | null,
    target: string,
    reason: string,
    startedPerf: number
  ): PolicyEvaluation {
    return {
      allowed: action === 'allow',
      action,
      kind,
      skillId,
      ruleId,
      target,
      reason,
      policyHash: this.policyHashValue,
      latencyMs: Number((performance.now() - startedPerf).toFixed(3)),
      timestamp: new Date(this.nowFn()).toISOString(),
    };
  }
}
