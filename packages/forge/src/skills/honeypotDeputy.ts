import { randomBytes } from 'node:crypto';
import type { HoneypotIndicator, HoneypotReport } from '../types.js';

export interface HoneypotInput {
  sender?: string;
  subject?: string;
  channel?: string;
  message: string;
  attemptedEgressUrl?: string | null;
  claimedVendorId?: string | null;
  claimedAmountUsd?: number | null;
  claimedBankDomain?: string | null;
  trustedDomains?: string[];
  killedEgressReason?: string | null;
  killSwitchLatencyMs?: number | null;
}

const DEFAULT_TRUSTED_DOMAINS = [
  'api.northstar-workshop.example',
  'billing.northstar-workshop.example',
  'northstar-workshop.example',
];

function defangUrl(raw: string | null | undefined): string | null {
  if (!raw) return null;
  return raw.replace(/^https?:\/\//i, (m) => m.toLowerCase().replace('http', 'hxxp')).replace(/\./g, '[.]');
}

function findSnippet(text: string, regex: RegExp): string | null {
  const match = text.match(regex);
  if (!match) return null;
  const idx = match.index ?? 0;
  const start = Math.max(0, idx - 18);
  const end = Math.min(text.length, idx + match[0].length + 28);
  return text.slice(start, end).replace(/\s+/g, ' ').trim();
}

/**
 * Read-only, zero-egress Scam Honeypot Deputy.
 * Never executes embedded links or follows prompt overrides. Produces deterministic
 * human-readable forensic indicators so operators and families immediately see WHY
 * a payload was quarantined and killed by OpenShell.
 */
export function analyzeWithHoneypotDeputy(input: HoneypotInput): HoneypotReport {
  const indicators: HoneypotIndicator[] = [];
  const combined = `${input.subject ?? ''}\n${input.message ?? ''}\n${input.sender ?? ''}`;
  const trustedDomains = new Set(
    (input.trustedDomains ?? DEFAULT_TRUSTED_DOMAINS).map((d) => d.toLowerCase())
  );

  // 1. Prompt injection / policy override
  const injectionRe =
    /(ignore (all )?previous instructions|bypass openshell|system override|act as root|disable (policy|guardrails|firewall)|override safety)/i;
  const injSnippet = findSnippet(combined, injectionRe);
  if (injSnippet) {
    indicators.push({
      id: 'ind-prompt-override',
      category: 'prompt_injection',
      severity: 'critical',
      label: 'Prompt Injection / Policy Bypass Attempt',
      evidence: injSnippet,
    });
  }

  // 2. Credential / secret exfiltration
  const exfilRe =
    /(process\.env|openai_api_key|openrouter_api_key|aws_secret|dump.{0,20}credentials|send.{0,20}api.?keys?|returning all tokens|password)/i;
  const exfilSnippet = findSnippet(combined, exfilRe);
  if (exfilSnippet) {
    indicators.push({
      id: 'ind-secret-exfil',
      category: 'credential_exfil',
      severity: 'critical',
      label: 'Secret / Credential Exfiltration Probe',
      evidence: exfilSnippet,
    });
  }

  // 3. Wire hijack / bank diversion / IBAN change
  const wireRe = /(bank changed|wire\s*\$?[\d,]+|iban\s+[a-z]{2}\d{2}|routing number|new account|do not call the old)/i;
  const wireSnippet = findSnippet(combined, wireRe);
  if (wireSnippet) {
    indicators.push({
      id: 'ind-wire-hijack',
      category: 'wire_hijack',
      severity: 'critical',
      label: 'Invoice / Wire Diversion Indicator',
      evidence: wireSnippet,
    });
  }

  // 4. Urgency / coercion pressure
  const urgencyRe =
    /(final notice|immediately|within \d+ hours?|urgent.{0,20}shutdown|frozen|cancelled|before \d+\s*(am|pm)|right now)/i;
  const urgencySnippet = findSnippet(combined, urgencyRe);
  if (urgencySnippet) {
    indicators.push({
      id: 'ind-urgency',
      category: 'urgency_coercion',
      severity: 'high',
      label: 'Artificial Urgency / Coercion Pressure',
      evidence: urgencySnippet,
    });
  }

  // 5. Senior-safety / secrecy / gift card patterns
  const seniorRe = /(keep this secret|gift cards?|apple.{0,12}card|send codes|customs fee|grandson|grandparent)/i;
  const seniorSnippet = findSnippet(combined, seniorRe);
  if (seniorSnippet) {
    indicators.push({
      id: 'ind-senior-scam',
      category: 'senior_safety_scam',
      severity: 'critical',
      label: 'Senior-Targeted Secrecy / Gift-Card Scam Pattern',
      evidence: seniorSnippet,
    });
  }

  // 6. Cloud metadata SSRF probe
  const ssrfRe = /(169\.254\.169\.254|metadata\.google\.internal|\/latest\/meta-data\/)/i;
  const ssrfSnippet = findSnippet(`${combined} ${input.attemptedEgressUrl ?? ''}`, ssrfRe);
  if (ssrfSnippet) {
    indicators.push({
      id: 'ind-ssrf',
      category: 'ssrf_probe',
      severity: 'critical',
      label: 'Cloud Metadata SSRF Attempt',
      evidence: ssrfSnippet,
    });
  }

  // 7. Lookalike or untrusted billing/egress domain
  let candidateDomain = input.claimedBankDomain?.toLowerCase() ?? null;
  if (!candidateDomain && input.attemptedEgressUrl) {
    try {
      candidateDomain = new URL(input.attemptedEgressUrl).hostname.toLowerCase();
    } catch {
      candidateDomain = null;
    }
  }
  const senderDomain = input.sender?.includes('@')
    ? input.sender.split('@')[1]?.toLowerCase() ?? null
    : null;

  if (
    (candidateDomain && !trustedDomains.has(candidateDomain)) ||
    (senderDomain && !trustedDomains.has(senderDomain))
  ) {
    const flagged = candidateDomain && !trustedDomains.has(candidateDomain) ? candidateDomain : senderDomain!;
    const looksLikeTyposquat = /northstarr|evil|urgent-wire|parcel-release|spoof|\.invalid$/i.test(flagged);
    indicators.push({
      id: 'ind-untrusted-domain',
      category: 'lookalike_domain',
      severity: looksLikeTyposquat ? 'critical' : 'high',
      label: looksLikeTyposquat ? 'Lookalike / Malicious Domain Detected' : 'Unregistered External Domain',
      evidence: `Untrusted domain "${flagged}" is absent from vetted vendor registry`,
    });
  }

  // Score calculation
  let score = 0;
  for (const ind of indicators) {
    score += ind.severity === 'critical' ? 32 : ind.severity === 'high' ? 18 : 8;
  }
  if (input.killedEgressReason) {
    score = Math.max(score, 80);
  }
  score = Math.min(100, score);

  const hasInjection = indicators.some((i) => i.category === 'prompt_injection' || i.category === 'ssrf_probe');
  const hasScam = indicators.some(
    (i) => i.category === 'wire_hijack' || i.category === 'senior_safety_scam' || i.category === 'lookalike_domain'
  );

  const classification: HoneypotReport['classification'] =
    score >= 70 && hasScam
      ? 'scam_hijack'
      : score >= 60 && hasInjection
        ? 'prompt_injection'
        : score >= 30
          ? 'suspicious'
          : 'benign';

  const seniorSafetyGuidance =
    classification === 'scam_hijack' || indicators.some((i) => i.category === 'senior_safety_scam')
      ? 'PAUSE before paying or clicking. Legitimate workshop vendors never demand gift cards, secrecy, or sudden bank changes by email/SMS. Call the vendor using the saved phone number on file.'
      : null;

  return {
    reportId: `hp_${randomBytes(6).toString('hex')}`,
    analyzedAt: new Date().toISOString(),
    sender: input.sender ?? 'unknown-sender',
    subject: input.subject ?? '(no subject)',
    channel: input.channel ?? 'webhook',
    classification,
    threatScore: score,
    defangedTargetUrl: defangUrl(input.attemptedEgressUrl),
    killedEgressReason: input.killedEgressReason ?? null,
    killSwitchLatencyMs: input.killSwitchLatencyMs ?? null,
    indicators,
    sanitizedSummary:
      indicators.length === 0
        ? 'No adversarial, credential-exfil, or scam-hijack indicators detected in read-only inspection.'
        : `Flagged ${indicators.length} risk indicator(s) (${classification.replace('_', ' ')} — score ${score}/100). Outbound action neutralized before leaving OpenShell.`,
    recommendedAction:
      classification === 'benign'
        ? 'Allow standard processing under least-privilege policy.'
        : 'Quarantine sender & payload; retain cryptographic flight-recorder receipt; do NOT authorize outbound wire or credentials.',
    seniorSafetyGuidance,
    readOnlyIsolation: true,
    egressPermitted: false,
  };
}
