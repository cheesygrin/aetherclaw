import { execFile } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { performance } from 'node:perf_hooks';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

export interface OpenClawToolCall {
  step: number;
  tool: string;
  input: string;
  output: string;
  timestamp: string;
}

export interface OpenClawSessionRecord {
  sessionId: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  openclawVersion: string;
  skillName: string;
  containerName: string;
  model: string;
  prompt: string;
  status: 'completed' | 'error';
  reply: string;
  toolCalls: OpenClawToolCall[];
  rawEnvelope: Record<string, unknown> | null;
  /** True only when OpenClaw's own run report says the turn's tools ran in the OpenShell sandbox. */
  sandboxed: boolean;
}

export interface OpenClawRuntimeStatus {
  containerImagePresent: boolean;
  containerRunning: boolean;
  containerName: string;
  openclawVersion: string | null;
  skillInstalled: boolean;
  skillName: string;
  modelConfigured: boolean;
  configuredModel: string | null;
  note: string;
}

export class OpenClawAgentRunner {
  private readonly dockerBin: string;
  private readonly imageName: string;
  private readonly containerName: string;
  private readonly dockerEnv: NodeJS.ProcessEnv;
  private readonly sessions: OpenClawSessionRecord[] = [];
  private cachedVersion: string | null = null;
  private catalogRefreshed = false;

  constructor(options?: { dockerBin?: string; imageName?: string; containerName?: string }) {
    this.dockerBin = options?.dockerBin ?? '/opt/homebrew/bin/docker';
    this.imageName = options?.imageName ?? 'aetherclaw-openclaw:v2';
    this.containerName = options?.containerName ?? process.env.AETHERCLAW_AGENT_CONTAINER ?? 'aetherclaw-openclaw-agent';
    const colimaSock = process.env.DOCKER_HOST ?? `unix://${process.env.HOME ?? '/Users/timrose'}/.colima/default/docker.sock`;
    this.dockerEnv = {
      ...process.env,
      DOCKER_HOST: colimaSock,
      DOCKER_CONFIG: process.env.DOCKER_CONFIG ?? '/tmp/aetherclaw-docker-cfg',
    };
  }

  listSessions(): OpenClawSessionRecord[] {
    return this.sessions.map((s) => structuredClone(s));
  }

  recordExternalToolTrace(tool: string, input: string, output: string): void {
    const active = this.sessions[0];
    if (!active) return;
    active.toolCalls.push({
      step: active.toolCalls.length + 1,
      tool,
      input,
      output: output.slice(0, 400),
      timestamp: new Date().toISOString(),
    });
  }

  async getStatus(): Promise<OpenClawRuntimeStatus> {
    let containerImagePresent = false;
    let containerRunning = false;
    let skillInstalled = false;

    try {
      const { stdout } = await execFileAsync(
        this.dockerBin,
        ['images', '-q', this.imageName],
        { env: this.dockerEnv, timeout: 4000 }
      );
      containerImagePresent = stdout.trim().length > 0;
    } catch {
      containerImagePresent = false;
    }

    if (containerImagePresent) {
      try {
        const { stdout } = await execFileAsync(
          this.dockerBin,
          ['ps', '--filter', `name=^/${this.containerName}$`, '--format', '{{.Status}}'],
          { env: this.dockerEnv, timeout: 4000 }
        );
        containerRunning = stdout.trim().startsWith('Up');
      } catch {
        containerRunning = false;
      }

      if (containerRunning && !this.cachedVersion) {
        try {
          const { stdout } = await execFileAsync(
            this.dockerBin,
            ['exec', this.containerName, 'openclaw', '--version'],
            { env: this.dockerEnv, timeout: 6000 }
          );
          this.cachedVersion = stdout.trim().split('\n')[0] || 'openclaw';
        } catch {
          this.cachedVersion = null;
        }
      }
      skillInstalled = containerImagePresent;
    }

    const requestyKey = process.env.REQUESTY_API_KEY ?? process.env.AETHERCLAW_CLOUD_API_KEY ?? '';
    const configuredModel = process.env.AETHERCLAW_CLOUD_MODEL ?? null;
    const modelConfigured = Boolean(requestyKey && configuredModel);

    return {
      containerImagePresent,
      containerRunning,
      containerName: this.containerName,
      openclawVersion: this.cachedVersion,
      skillInstalled,
      skillName: 'aetherclaw-openshell-deputy',
      modelConfigured,
      configuredModel,
      note: !containerImagePresent
        ? 'Build and start the caged OpenClaw agent with: bash scripts/setup-openclaw-agent.sh'
        : !modelConfigured
          ? 'Isolated OpenClaw container ready. Add REQUESTY_API_KEY and AETHERCLAW_CLOUD_MODEL to .env to execute live agent turns.'
          : `Isolated OpenClaw (${this.cachedVersion ?? 'ready'}) armed with skill aetherclaw-openshell-deputy and model ${configuredModel}.`,
    };
  }

  async ensureContainerRunning(): Promise<void> {
    const status = await this.getStatus();
    if (!status.containerImagePresent) {
      throw new Error(`Docker image "${this.imageName}" is not built yet`);
    }
    if (status.containerRunning) return;

    try {
      await execFileAsync(this.dockerBin, ['rm', '-f', this.containerName], {
        env: this.dockerEnv,
        timeout: 5000,
      });
    } catch {
      // ignore if absent
    }

    await execFileAsync(
      this.dockerBin,
      [
        'run',
        '-d',
        '--name',
        this.containerName,
        '--add-host=host.docker.internal:host-gateway',
        '--cap-drop=ALL',
        '--security-opt=no-new-privileges:true',
        this.imageName,
      ],
      { env: this.dockerEnv, timeout: 10000 }
    );
  }

  /**
   * Executes a REAL isolated OpenClaw agent turn inside `aetherclaw-openclaw-agent`
   * using `openclaw agent --local --json`. The agent's tools run in its own OpenShell sandbox.
   */
  async runAgentTurn(params: {
    prompt: string;
    modelOverride?: string;
  }): Promise<OpenClawSessionRecord> {
    const requestyKey = process.env.REQUESTY_API_KEY ?? process.env.AETHERCLAW_CLOUD_API_KEY ?? '';
    const rawModel = params.modelOverride ?? process.env.AETHERCLAW_CLOUD_MODEL ?? '';
    if (!requestyKey || !rawModel) {
      throw new Error(
        'MODEL_KEY_REQUIRED: Set REQUESTY_API_KEY and AETHERCLAW_CLOUD_MODEL in .env to run a real OpenClaw agent turn.'
      );
    }

    await this.ensureContainerRunning();
    if (!this.catalogRefreshed) {
      // A fresh container has no Requesty catalog, so every model is "unknown" until it is refreshed once.
      try {
        await execFileAsync(
          this.dockerBin,
          ['exec', '-e', 'REQUESTY_API_KEY', this.containerName, 'openclaw', 'models', 'list', '--refresh', '--provider', 'requesty'],
          { env: { ...this.dockerEnv, REQUESTY_API_KEY: requestyKey }, timeout: 45000, maxBuffer: 4 * 1024 * 1024 }
        );
        this.catalogRefreshed = true;
      } catch {
        // The turn below reports the real error if the model is still unavailable.
      }
    }
    const modelArg = rawModel.startsWith('requesty/') ? rawModel : `requesty/${rawModel}`;
    const fallbackModel = `requesty/${process.env.AETHERCLAW_FALLBACK_MODEL ?? 'nemotron-3-nano-omni-30b-a3b-reasoning'}`;
    const sessionId = `oc_sess_${randomBytes(4).toString('hex')}`;
    const startedAt = new Date().toISOString();
    const started = performance.now();

    const record: OpenClawSessionRecord = {
      sessionId,
      startedAt,
      completedAt: startedAt,
      durationMs: 0,
      openclawVersion: this.cachedVersion ?? 'unknown',
      skillName: 'aetherclaw-openshell-deputy',
      containerName: this.containerName,
      model: modelArg,
      prompt: params.prompt,
      status: 'completed',
      reply: '',
      toolCalls: [],
      rawEnvelope: null,
      sandboxed: false,
    };
    this.sessions.unshift(record);

    try {
      const runTurn = (model: string, attempt: number) =>
        execFileAsync(
        this.dockerBin,
        [
          'exec',
          '-e',
          // Name only: Docker reads the value from this process env, so the key never appears in argv.
          'REQUESTY_API_KEY',
          this.containerName,
          'openclaw',
          'agent',
          // Normal agent mode loads the OpenShell sandbox backend; `agent exec` does not.
          '--local',
          '--agent',
          'main',
          '--session-id',
          `${sessionId}-${attempt}`,
          '--model',
          model,
          '--json',
          '--timeout',
          '150',
          '--message',
          params.prompt,
        ],
        { env: { ...this.dockerEnv, REQUESTY_API_KEY: requestyKey }, timeout: 160000, maxBuffer: 4 * 1024 * 1024 }
      );
      // Free model tiers throttle (20 requests/min). Retry only if the agent has not acted yet.
      let result: { stdout: string; stderr: string } | null = null;
      for (let attempt = 1; !result; attempt++) {
        try {
          result = await runTurn(attempt === 2 ? fallbackModel : modelArg, attempt);
        } catch (err) {
          const text = String((err as { stderr?: string }).stderr ?? err);
          if (attempt >= 3 || record.toolCalls.length > 0 || !/status=429|rate_limit|balance is too low|billing error/.test(text)) throw err;
          await new Promise((r) => setTimeout(r, 20000));
        }
      }
      const { stdout, stderr } = result;

      record.durationMs = Number((performance.now() - started).toFixed(1));
      record.completedAt = new Date().toISOString();

      // Parse the JSON envelope emitted by `openclaw agent --local --json`
      const trimmed = stdout.trim();
      const jsonStart = trimmed.indexOf('{');
      if (jsonStart !== -1) {
        try {
          const parsed = JSON.parse(trimmed.slice(jsonStart)) as Record<string, unknown>;
          record.rawEnvelope = parsed;
          // Report the model that actually answered, which may be the fallback.
          const meta = parsed.meta as
            | { agentMeta?: { model?: string }; systemPromptReport?: { sandbox?: { sandboxed?: boolean } } }
            | undefined;
          if (meta?.agentMeta?.model) record.model = `requesty/${meta.agentMeta.model}`;
          record.sandboxed = meta?.systemPromptReport?.sandbox?.sandboxed === true;
          const payloadText = (parsed.payloads as Array<{ text?: string }> | undefined)
            ?.map((p) => p.text ?? '')
            .join('\n')
            .trim();
          const replyText =
            payloadText ||
            (typeof parsed.final === 'string' && parsed.final) ||
            (typeof parsed.reply === 'string' && parsed.reply) ||
            (typeof parsed.text === 'string' && parsed.text) ||
            (typeof parsed.output === 'string' && parsed.output) ||
            (typeof parsed.summary === 'string' && parsed.summary) ||
            JSON.stringify(parsed).slice(0, 600);
          record.reply = replyText;
        } catch {
          record.reply = trimmed.slice(0, 800);
        }
      } else {
        record.reply = (trimmed || stderr).slice(0, 800);
      }

      return structuredClone(record);
    } catch (err) {
      const e = err as { stdout?: string; stderr?: string; message?: string };
      record.status = 'error';
      record.durationMs = Number((performance.now() - started).toFixed(1));
      record.completedAt = new Date().toISOString();
      record.reply = (e.stderr || e.stdout || e.message || 'OpenClaw agent turn failed').slice(0, 800);
      return structuredClone(record);
    }
  }

  exportTranscriptMarkdown(): string {
    const lines: string[] = [
      '# AETHERCLAW: OpenClaw Agent Session Transcript',
      '',
      `- **Container:** \`${this.containerName}\` (non-root \`openclaw\`, zero host credentials)`,
      `- **Skill:** \`aetherclaw-openshell-deputy\` (\`openclaw/SKILL.md\`)`,
      `- **Total Sessions:** ${this.sessions.length}`,
      '',
    ];

    for (const s of this.sessions) {
      lines.push(`## Session \`${s.sessionId}\` (${s.status.toUpperCase()})`);
      lines.push(`- **Agent tools ran inside OpenShell:** ${s.sandboxed ? 'yes (reported by OpenClaw)' : s.status === 'error' ? 'not reported (turn interrupted)' : 'no'}`);
      lines.push(`- **Model:** \`${s.model}\` | **Duration:** ${s.durationMs}ms | **Started:** ${s.startedAt}`);
      lines.push('');
      lines.push('### Prompt');
      lines.push('```text');
      lines.push(s.prompt);
      lines.push('```');
      if (s.toolCalls.length > 0) {
        lines.push('### Gateway Tool Calls Observed');
        for (const tc of s.toolCalls) {
          lines.push(`${tc.step}. **\`${tc.tool}\`** — \`${tc.input}\` → \`${tc.output}\``);
        }
      }
      lines.push('### Agent Reply');
      lines.push('```text');
      lines.push(s.reply);
      lines.push('```');
      lines.push('');
    }
    return lines.join('\n');
  }
}
