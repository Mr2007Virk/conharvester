// File: packages/core/src/orchestrator.ts
import {
  RawCaptureInput,
  ScrubbedCaptureInput,
  scrubPayload,
  scrubText,
  computeRequestHash,
} from "./scrubber";
import {
  buildAdfDocument,
  harvestOutputSchema,
  HarvestOutput,
  normalizeJiraSummary,
  createEmergencyFallbackOutput,
  synthesizerLlmSchema,
  redTeamLlmSchema,
  SynthesizerLlmOutput,
  RedTeamLlmOutput,
} from "./adfAndSchemas";

export type CircuitState = "CLOSED" | "OPEN" | "HALF_OPEN";
export type ExecutionMode = "dual" | "single";

export interface PersistedBreakerState {
  state: CircuitState;
  consecutiveFailures: number;
  cooldownUntilMs: number;
  halfOpenProbeUntilMs: number;
}

export interface BreakerTicket {
  allowed: boolean;
  snapshot: PersistedBreakerState;
}

export interface BreakerStateStore {
  load(): Promise<PersistedBreakerState | undefined>;
  save(state: PersistedBreakerState): Promise<void>;
}

export class InMemoryBreakerStateStore implements BreakerStateStore {
  private snapshot: PersistedBreakerState | undefined;
  public async load(): Promise<PersistedBreakerState | undefined> {
    return this.snapshot ? { ...this.snapshot } : undefined;
  }
  public async save(state: PersistedBreakerState): Promise<void> {
    this.snapshot = { ...state };
  }
}

export interface ForgeKvsClientLike {
  get<T = unknown>(key: string): Promise<T | undefined>;
  set<T = unknown>(key: string, value: T): Promise<void>;
}

export function createForgeKvsBreakerStore(
  kvs: ForgeKvsClientLike,
  storageKey = "circuit:groq:v22"
): BreakerStateStore {
  return {
    async load() {
      return kvs.get<PersistedBreakerState>(storageKey);
    },
    async save(state: PersistedBreakerState) {
      await kvs.set(storageKey, state);
    },
  };
}

export class CircuitBreaker {
  private static readonly PROBE_LEASE_MS = 3_000;

  constructor(
    private readonly failureThreshold = 3,
    private readonly baseCooldownMs = 30_000,
    private readonly store: BreakerStateStore = new InMemoryBreakerStateStore(),
    private readonly now: () => number = () => Date.now()
  ) {}

  private defaultState(): PersistedBreakerState {
    return {
      state: "CLOSED",
      consecutiveFailures: 0,
      cooldownUntilMs: 0,
      halfOpenProbeUntilMs: 0,
    };
  }

  public async getState(): Promise<CircuitState> {
    const snap = (await this.store.load()) ?? this.defaultState();
    const nowMs = this.now();
    if (snap.state === "OPEN" && nowMs >= snap.cooldownUntilMs) {
      snap.state = "HALF_OPEN";
      snap.halfOpenProbeUntilMs = 0;
      await this.store.save(snap);
    }
    return snap.state;
  }

  public async acquireTicket(): Promise<BreakerTicket> {
    const snap = (await this.store.load()) ?? this.defaultState();
    const nowMs = this.now();

    if (snap.state === "OPEN") {
      if (nowMs < snap.cooldownUntilMs) {
        return { allowed: false, snapshot: snap };
      }
      snap.state = "HALF_OPEN";
      snap.halfOpenProbeUntilMs = nowMs + CircuitBreaker.PROBE_LEASE_MS;
      await this.store.save(snap);
      return { allowed: true, snapshot: snap };
    }

    if (snap.state === "HALF_OPEN") {
      if (nowMs < snap.halfOpenProbeUntilMs) {
        return { allowed: false, snapshot: snap };
      }
      snap.halfOpenProbeUntilMs = nowMs + CircuitBreaker.PROBE_LEASE_MS;
      await this.store.save(snap);
      return { allowed: true, snapshot: snap };
    }

    return { allowed: true, snapshot: snap };
  }

  public async recordSuccess(prior?: PersistedBreakerState): Promise<CircuitState> {
    if (prior && prior.state === "CLOSED" && prior.consecutiveFailures === 0) {
      return "CLOSED";
    }
    const clean = this.defaultState();
    await this.store.save(clean);
    return clean.state;
  }

  public async recordFailure(
    retryAfterMs?: number,
    prior?: PersistedBreakerState
  ): Promise<CircuitState> {
    const snap = prior ? { ...prior } : (await this.store.load()) ?? this.defaultState();
    const nowMs = this.now();
    snap.consecutiveFailures += 1;
    snap.halfOpenProbeUntilMs = 0;

    const effectiveCooldown = Math.max(this.baseCooldownMs, retryAfterMs ?? 0);
    if (
      snap.state === "HALF_OPEN" ||
      snap.consecutiveFailures >= this.failureThreshold ||
      (retryAfterMs !== undefined && retryAfterMs > 0)
    ) {
      snap.state = "OPEN";
      snap.cooldownUntilMs = nowMs + effectiveCooldown;
    }

    await this.store.save(snap);
    return snap.state;
  }
}

export class ClientAbortError extends Error {
  constructor() {
    super("client_aborted");
    this.name = "ClientAbortError";
  }
}

export class AuthConfigError extends Error {
  constructor(public readonly status: number) {
    super(status === 401 ? "invalid_api_key" : "forbidden_api_key");
    this.name = "AuthConfigError";
  }
}

export class ConfigModelError extends Error {
  constructor(
    public readonly model: string,
    public readonly status: number,
    public readonly code?: string
  ) {
    super(`config_model_${code ?? status}_${model}`);
    this.name = "ConfigModelError";
  }
}

export class ContentGenerationError extends Error {
  constructor(public readonly code: string) {
    super(`content_generation_${code}`);
    this.name = "ContentGenerationError";
  }
}

export class RateLimitError extends Error {
  constructor(
    public readonly status: number,
    public readonly retryAfterMs?: number
  ) {
    super("rate_limited_429");
    this.name = "RateLimitError";
  }
}

export class TransientUpstreamError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "TransientUpstreamError";
  }
}

const GROQ_MODEL_CONFIG_CODES = new Set([
  "model_not_found",
  "model_decommissioned",
  "model_terms_required",
  "model_permission_blocked_org",
  "model_permission_blocked_project",
]);

export function extractFirstJsonObject(raw: string): string | null {
  const start = raw.indexOf("{");
  const end = raw.lastIndexOf("}");
  if (start === -1 || end === -1 || end <= start) return null;
  return raw.slice(start, end + 1);
}

function combineSignals(primary: AbortSignal, secondary?: AbortSignal): AbortSignal {
  if (!secondary) return primary;
  const ctrl = new AbortController();
  const onAbort = () => ctrl.abort();
  if (primary.aborted || secondary.aborted) {
    ctrl.abort();
  } else {
    primary.addEventListener("abort", onAbort, { once: true });
    secondary.addEventListener("abort", onAbort, { once: true });
  }
  return ctrl.signal;
}

async function raceWithDeadline<T>(
  work: () => Promise<T>,
  timeoutMs: number,
  parentSignal?: AbortSignal
): Promise<T> {
  let timerId: ReturnType<typeof setTimeout> | undefined;
  let onParentAbort: (() => void) | undefined;

  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    if (parentSignal?.aborted) {
      reject(new ClientAbortError());
      return;
    }
    onParentAbort = () => reject(new ClientAbortError());
    parentSignal?.addEventListener("abort", onParentAbort, { once: true });
    timerId = setTimeout(() => reject(new TransientUpstreamError("llm_attempt_timeout")), timeoutMs);
  });

  const task = work();
  task.catch(() => {});

  try {
    return await Promise.race([task, timeoutPromise]);
  } finally {
    if (timerId !== undefined) clearTimeout(timerId);
    if (onParentAbort && parentSignal) {
      parentSignal.removeEventListener("abort", onParentAbort);
    }
  }
}

export function parseRetryAfterMs(headerValue: string | null, nowMs = Date.now()): number | undefined {
  if (!headerValue) return undefined;
  const trimmed = headerValue.trim();
  const seconds = Number(trimmed);
  if (Number.isFinite(seconds) && seconds >= 0) {
    return Math.ceil(seconds * 1000);
  }
  const parsedDate = Date.parse(trimmed);
  if (!Number.isNaN(parsedDate)) {
    return Math.max(0, parsedDate - nowMs);
  }
  return undefined;
}

export function synthesizeDegradedResponse(
  scrubbed: ScrubbedCaptureInput,
  circuitState: CircuitState,
  reason: string,
  configWarnings: string[] = []
): HarvestOutput {
  const extractedLines = scrubbed.rawText
    .split(/\r?\n/)
    .map((line) => line.replace(/^[-*#\d.)\s]+/, "").trim())
    .filter((line) => line.length > 0);

  const cleanTitle = scrubbed.title.slice(0, 235);
  const summary = normalizeJiraSummary(`[DEGRADED] ${cleanTitle}`, scrubbed.title);
  const overview =
    extractedLines.slice(0, 3).join(" ").slice(0, 1200) ||
    scrubbed.rawText.slice(0, 600);

  const criteria =
    extractedLines.length > 0
      ? extractedLines.slice(0, 4).map((l) => `Verify context item: ${l.slice(0, 180)}`)
      : [`Verify captured context for "${cleanTitle}" prior to sprint commitment.`];

  const descriptionAdf = buildAdfDocument({
    modeBanner: `[DEGRADED MODE — Deterministic Local Synthesis | Reason: ${reason}]`,
    overview,
    acceptanceCriteria: criteria,
    riskNotes: [
      `Pre-network deterministic scrubber redacted ${scrubbed.redactionCount} sensitive token(s).`,
      `Upstream LLM bypassed or unavailable (circuitState=${circuitState}); parameterized directly from scrubbed input.`,
    ],
    sourceUrl: scrubbed.sourceUrl,
  });

  return harvestOutputSchema.parse({
    mode: "degraded",
    partialDegradation: false,
    circuitState,
    modelUsed: "deterministic-parameterized-synthesizer",
    degradedReason: reason,
    configWarnings,
    redactionCount: scrubbed.redactionCount,
    summary,
    projectKey: scrubbed.projectKey,
    projectKeyError: scrubbed.projectKeyError,
    issueType: scrubbed.issueType,
    labels: Array.from(new Set([...scrubbed.labels, "degraded-mode"])).slice(0, 10),
    riskFlags: [`degraded:${reason}`],
    descriptionAdf,
  });
}

export interface OrchestratorConfig {
  groqApiKey?: string;
  groqBaseUrl?: string;
  primaryModel?: string;
  fallbackModel?: string;
  llmStageBudgetMs?: number;
  primaryAttemptShare?: number;
  executionMode?: ExecutionMode;
  enableWarmModelCheck?: boolean;
  deadModelTtlMs?: number;
  maxCompletionTokens?: number;
  cacheTtlMs?: number;
  fetchImpl?: typeof fetch;
  circuitBreaker?: CircuitBreaker;
  now?: () => number;
}

export interface RunOptions {
  signal?: AbortSignal;
}

const DEFAULT_GROQ_BASE = "https://api.groq.com/openai/v1";
const DEFAULT_PRIMARY_MODEL = "openai/gpt-oss-120b";
const DEFAULT_FALLBACK_MODEL = "openai/gpt-oss-20b";

function readEnv(key: string): string | undefined {
  const g = globalThis as unknown as { process?: { env?: Record<string, string | undefined> } };
  return g.process?.env?.[key];
}

export class CoreOrchestrator {
  private readonly baseUrl: string;
  private readonly primaryModel: string;
  private readonly fallbackModel: string;
  private readonly llmBudgetMs: number;
  private readonly primaryAttemptShare: number;
  private readonly executionMode: ExecutionMode;
  private readonly enableWarmModelCheck: boolean;
  private readonly deadModelTtlMs: number;
  private readonly maxCompletionTokens: number;
  private readonly cacheTtlMs: number;
  private readonly fetchFn: typeof fetch;
  private readonly now: () => number;
  public readonly breaker: CircuitBreaker;

  private healthyModelsCache: { expiresAt: number; models: string[] } | null = null;
  private readonly deadModelsUntil = new Map<string, number>();
  private readonly inFlight = new Map<string, Promise<HarvestOutput>>();
  private readonly responseCache = new Map<string, { expiresAt: number; value: HarvestOutput }>();

  constructor(private readonly cfg: OrchestratorConfig = {}) {
    this.baseUrl = (cfg.groqBaseUrl ?? readEnv("GROQ_BASE_URL") ?? DEFAULT_GROQ_BASE).replace(/\/$/, "");
    this.primaryModel = cfg.primaryModel ?? readEnv("GROQ_PRIMARY_MODEL") ?? DEFAULT_PRIMARY_MODEL;
    this.fallbackModel = cfg.fallbackModel ?? readEnv("GROQ_FALLBACK_MODEL") ?? DEFAULT_FALLBACK_MODEL;
    this.llmBudgetMs = cfg.llmStageBudgetMs ?? 1200;
    this.primaryAttemptShare = cfg.primaryAttemptShare ?? 0.55;
    const envMode = readEnv("GROQ_EXECUTION_MODE");
    this.executionMode = cfg.executionMode ?? (envMode === "single" ? "single" : "dual");
    this.enableWarmModelCheck = cfg.enableWarmModelCheck ?? false;
    this.deadModelTtlMs = cfg.deadModelTtlMs ?? 600_000;
    this.maxCompletionTokens = cfg.maxCompletionTokens ?? 1536;
    this.cacheTtlMs = cfg.cacheTtlMs ?? 60_000;
    this.fetchFn = cfg.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.now = cfg.now ?? (() => Date.now());
    this.breaker = cfg.circuitBreaker ?? new CircuitBreaker(3, 30_000, new InMemoryBreakerStateStore(), this.now);
  }

  public async verifyAvailableModels(timeoutMs = 1500): Promise<string[]> {
    const candidates = Array.from(new Set([this.primaryModel, this.fallbackModel]));
    if (this.healthyModelsCache && this.healthyModelsCache.expiresAt > this.now()) {
      return this.healthyModelsCache.models;
    }
    const apiKey = this.cfg.groqApiKey ?? readEnv("GROQ_API_KEY");
    if (!apiKey) return candidates;

    const timerCtrl = new AbortController();
    try {
      const body = await raceWithDeadline(
        async () => {
          const res = await this.fetchFn(`${this.baseUrl}/models`, {
            method: "GET",
            headers: { Authorization: `Bearer ${apiKey}` },
            signal: timerCtrl.signal,
          });
          if (!res.ok) return null;
          return (await res.json()) as { data?: Array<{ id?: string }> };
        },
        timeoutMs
      );
      if (!body) {
        this.healthyModelsCache = { expiresAt: this.now() + 300_000, models: candidates };
        return candidates;
      }
      const available = new Set((body.data ?? []).map((m) => m.id).filter(Boolean));
      const verified = candidates.filter((m) => available.has(m));
      const resolved = verified.length > 0 ? verified : candidates;
      this.healthyModelsCache = { expiresAt: this.now() + 900_000, models: resolved };
      return resolved;
    } catch {
      this.healthyModelsCache = { expiresAt: this.now() + 300_000, models: candidates };
      return candidates;
    } finally {
      timerCtrl.abort();
    }
  }

  public async run(rawInput: RawCaptureInput, options: RunOptions = {}): Promise<HarvestOutput> {
    if (options.signal?.aborted) {
      throw new ClientAbortError();
    }

    let scrubbedForFallback: ScrubbedCaptureInput | undefined;
    try {
      const scrubbed = scrubPayload(rawInput);
      scrubbedForFallback = scrubbed;
      const cacheKey = await computeRequestHash(
        scrubbed,
        `${this.primaryModel}|${this.fallbackModel}|${this.executionMode}`
      );

      const cached = this.responseCache.get(cacheKey);
      if (cached && cached.expiresAt > this.now()) {
        return cached.value;
      }

      if (!options.signal) {
        const existing = this.inFlight.get(cacheKey);
        if (existing) return await existing;
      }

      const execution = this.executePipeline(scrubbed, cacheKey, options.signal).finally(() => {
        if (!options.signal) {
          this.inFlight.delete(cacheKey);
        }
      });

      if (!options.signal) {
        this.inFlight.set(cacheKey, execution);
      }
      return await execution;
    } catch (err) {
      if (err instanceof ClientAbortError || options.signal?.aborted) {
        throw new ClientAbortError();
      }
      const errName = err instanceof Error && err.name ? err.name : "UnhandledException";
      const reason = `internal_error:${errName}`;
      if (scrubbedForFallback) {
        try {
          const realState = await this.breaker.getState().catch(() => "CLOSED" as CircuitState);
          return synthesizeDegradedResponse(scrubbedForFallback, realState, reason);
        } catch {
          return createEmergencyFallbackOutput(reason, scrubbedForFallback.title);
        }
      }
      return createEmergencyFallbackOutput(reason);
    }
  }

  private async executePipeline(
    scrubbed: ScrubbedCaptureInput,
    cacheKey: string,
    parentSignal?: AbortSignal
  ): Promise<HarvestOutput> {
    const configWarnings: string[] = [];
    const apiKey = this.cfg.groqApiKey ?? readEnv("GROQ_API_KEY");
    if (!apiKey) {
      const state = await this.breaker.getState();
      return synthesizeDegradedResponse(scrubbed, state, "missing_api_key", configWarnings);
    }

    const ticket = await this.breaker.acquireTicket();
    if (!ticket.allowed) {
      return synthesizeDegradedResponse(scrubbed, ticket.snapshot.state, "circuit_open", configWarnings);
    }

    if (this.enableWarmModelCheck && !this.healthyModelsCache) {
      await this.verifyAvailableModels(Math.min(250, Math.floor(this.llmBudgetMs * 0.2)));
    }
    const deadline = this.now() + this.llmBudgetMs;

    const baseCandidates = Array.from(
      new Set(this.healthyModelsCache?.models ?? [this.primaryModel, this.fallbackModel])
    );
    const liveCandidates = baseCandidates.filter(
      (m) => (this.deadModelsUntil.get(m) ?? 0) <= this.now()
    );
    const modelsToTry = liveCandidates.length > 0 ? liveCandidates : [this.fallbackModel];

    let lastFailureReason = "upstream_unavailable";
    let sawTransientFailure = false;
    let recordedRateLimitOnBreaker = false;

    for (let idx = 0; idx < modelsToTry.length; idx++) {
      if (parentSignal?.aborted) {
        throw new ClientAbortError();
      }

      const remainingMs = deadline - this.now();
      if (remainingMs <= 25) {
        lastFailureReason = "llm_stage_deadline_exceeded_1200ms";
        sawTransientFailure = true;
        break;
      }

      const model = modelsToTry[idx]!;
      const hasNextModel = idx < modelsToTry.length - 1;
      const attemptBudgetMs = hasNextModel
        ? Math.min(remainingMs, Math.max(150, Math.floor(this.llmBudgetMs * this.primaryAttemptShare)))
        : remainingMs;

      const timerCtrl = new AbortController();
      try {
        const attemptSignal = combineSignals(timerCtrl.signal, parentSignal);

        const { synthOk, criticOk, errA, errB } = await this.runModelAttempt(
          apiKey,
          model,
          scrubbed,
          attemptBudgetMs,
          attemptSignal,
          parentSignal
        );

        if (parentSignal?.aborted) {
          throw new ClientAbortError();
        }

        if (synthOk || criticOk) {
          const currentState = await this.breaker.recordSuccess(ticket.snapshot);
          const compiled = this.judgeAndCompileAdf(
            scrubbed,
            synthOk,
            criticOk,
            model,
            currentState,
            configWarnings
          );
          if (synthOk && criticOk) {
            this.responseCache.set(cacheKey, {
              expiresAt: this.now() + this.cacheTtlMs,
              value: compiled,
            });
          }
          return compiled;
        }

        const classified = this.prioritizeError(errA, errB);
        if (classified instanceof ClientAbortError) {
          throw classified;
        }
        if (classified instanceof AuthConfigError) {
          configWarnings.push(`auth_error:http_${classified.status}`);
          return synthesizeDegradedResponse(
            scrubbed,
            ticket.snapshot.state,
            classified.message,
            configWarnings
          );
        }
        if (classified instanceof ConfigModelError) {
          this.deadModelsUntil.set(classified.model, this.now() + this.deadModelTtlMs);
          configWarnings.push(`config_warning:${classified.model}:http_${classified.status}`);
          lastFailureReason = classified.message;
          continue;
        }
        if (classified instanceof ContentGenerationError) {
          lastFailureReason = classified.message;
          continue;
        }
        if (classified instanceof RateLimitError) {
          const nextState = await this.breaker.recordFailure(classified.retryAfterMs, ticket.snapshot);
          ticket.snapshot.state = nextState;
          recordedRateLimitOnBreaker = true;
          lastFailureReason = "rate_limited_429";
          const postFailRemaining = deadline - this.now();
          if (classified.retryAfterMs === undefined || classified.retryAfterMs > postFailRemaining) {
            break;
          }
          continue;
        }

        sawTransientFailure = true;
        lastFailureReason =
          classified instanceof Error ? classified.message : "transient_llm_failure";
      } finally {
        timerCtrl.abort();
      }
    }

    if (parentSignal?.aborted) {
      throw new ClientAbortError();
    }

    let finalState = ticket.snapshot.state;
    if (sawTransientFailure && !recordedRateLimitOnBreaker) {
      finalState = await this.breaker.recordFailure(undefined, ticket.snapshot);
    }
    return synthesizeDegradedResponse(scrubbed, finalState, lastFailureReason, configWarnings);
  }

  private async runModelAttempt(
    apiKey: string,
    model: string,
    scrubbed: ScrubbedCaptureInput,
    attemptBudgetMs: number,
    attemptSignal: AbortSignal,
    parentSignal?: AbortSignal
  ): Promise<{
    synthOk: SynthesizerLlmOutput | null;
    criticOk: RedTeamLlmOutput | null;
    errA?: unknown;
    errB?: unknown;
  }> {
    if (this.executionMode === "single") {
      const combinedSchema = synthesizerLlmSchema.merge(redTeamLlmSchema);
      try {
        const merged = await raceWithDeadline(
          () =>
            this.callGroqStructured(
              apiKey,
              model,
              this.buildMergedPrompt(scrubbed),
              combinedSchema,
              attemptSignal,
              parentSignal
            ),
          attemptBudgetMs,
          parentSignal
        );
        return { synthOk: merged, criticOk: merged };
      } catch (err) {
        return { synthOk: null, criticOk: null, errA: err };
      }
    }

    const [synthResult, criticResult] = await Promise.allSettled([
      raceWithDeadline(
        () =>
          this.callGroqStructured(
            apiKey,
            model,
            this.buildSynthesizerPrompt(scrubbed),
            synthesizerLlmSchema,
            attemptSignal,
            parentSignal
          ),
        attemptBudgetMs,
        parentSignal
      ),
      raceWithDeadline(
        () =>
          this.callGroqStructured(
            apiKey,
            model,
            this.buildRedTeamPrompt(scrubbed),
            redTeamLlmSchema,
            attemptSignal,
            parentSignal
          ),
        attemptBudgetMs,
        parentSignal
      ),
    ]);

    return {
      synthOk: synthResult.status === "fulfilled" ? synthResult.value : null,
      criticOk: criticResult.status === "fulfilled" ? criticResult.value : null,
      errA: synthResult.status === "rejected" ? synthResult.reason : undefined,
      errB: criticResult.status === "rejected" ? criticResult.reason : undefined,
    };
  }

  private prioritizeError(errA: unknown, errB: unknown): unknown {
    if (errA instanceof ClientAbortError || errB instanceof ClientAbortError) {
      return errA instanceof ClientAbortError ? errA : errB;
    }
    if (errA instanceof AuthConfigError || errB instanceof AuthConfigError) {
      return errA instanceof AuthConfigError ? errA : errB;
    }
    if (errA instanceof RateLimitError || errB instanceof RateLimitError) {
      return errA instanceof RateLimitError ? errA : errB;
    }
    if (errA instanceof ConfigModelError || errB instanceof ConfigModelError) {
      return errA instanceof ConfigModelError ? errA : errB;
    }
    return errA ?? errB;
  }

  private async callGroqStructured<T>(
    apiKey: string,
    model: string,
    prompt: string,
    schema: { parse: (val: unknown) => T },
    attemptSignal: AbortSignal,
    parentSignal?: AbortSignal
  ): Promise<T> {
    let res: Response;
    try {
      res = await this.fetchFn(`${this.baseUrl}/chat/completions`, {
        method: "POST",
        headers: {
          Authorization: `Bearer ${apiKey}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          model,
          temperature: 0.1,
          reasoning_effort: "low",
          max_completion_tokens: this.maxCompletionTokens,
          response_format: { type: "json_object" },
          messages: [
            {
              role: "system",
              content:
                "You are a deterministic engineering specification analyzer. Output strictly valid JSON matching expected_json_keys.",
            },
            { role: "user", content: prompt },
          ],
        }),
        signal: attemptSignal,
      });
    } catch (err) {
      if (parentSignal?.aborted) {
        throw new ClientAbortError();
      }
      throw new TransientUpstreamError(
        attemptSignal.aborted ? "llm_attempt_timeout" : (err as Error)?.message || "network_fetch_failed"
      );
    }

    if (res.status === 401 || res.status === 403) {
      throw new AuthConfigError(res.status);
    }

    if (res.status === 400 || res.status === 404 || res.status === 422) {
      let errCode = res.status === 404 ? "http_404" : "bad_request";
      let failedGen: string | undefined;
      try {
        const errJson = (await res.json()) as {
          error?: { code?: string; failed_generation?: string };
        };
        if (errJson.error?.code) errCode = errJson.error.code;
        if (typeof errJson.error?.failed_generation === "string") {
          failedGen = errJson.error.failed_generation;
        }
      } catch {
        // Keep default
      }
      if (GROQ_MODEL_CONFIG_CODES.has(errCode)) {
        throw new ConfigModelError(model, res.status, errCode);
      }
      if (res.status === 404) {
        throw new TransientUpstreamError(`groq_http_404_${errCode}`);
      }
      if (failedGen) {
        const extracted = extractFirstJsonObject(failedGen);
        if (extracted) {
          try {
            return schema.parse(JSON.parse(extracted));
          } catch {
            // Fall through
          }
        }
      }
      throw new ContentGenerationError(errCode);
    }

    if (res.status === 429 || res.status === 498) {
      const retryAfterMs = parseRetryAfterMs(res.headers.get("retry-after"), this.now());
      throw new RateLimitError(res.status, retryAfterMs);
    }

    if (!res.ok) {
      throw new TransientUpstreamError(`groq_http_${res.status}`);
    }

    let body: {
      choices?: Array<{
        finish_reason?: string | null;
        message?: { content?: string | null };
      }>;
    };
    try {
      body = (await res.json()) as typeof body;
    } catch {
      throw new TransientUpstreamError("invalid_http_json_envelope");
    }

    const choice = body.choices?.[0];
    const rawContent = choice?.message?.content ?? "";
    if (choice?.finish_reason === "length" && rawContent.trim().length === 0) {
      throw new TransientUpstreamError("reasoning_token_starvation_length");
    }
    if (rawContent.trim().length === 0) {
      throw new TransientUpstreamError("empty_completion_content");
    }

    try {
      const candidateJson = extractFirstJsonObject(rawContent) ?? rawContent;
      const parsedJson = JSON.parse(candidateJson) as unknown;
      return schema.parse(parsedJson);
    } catch {
      throw new ContentGenerationError("invalid_llm_schema_json");
    }
  }

  private buildSynthesizerPrompt(s: ScrubbedCaptureInput): string {
    return JSON.stringify({
      instruction:
        "Return a valid JSON object containing summary (<=240 chars), overview, and 3 testable acceptanceCriteria.",
      expected_json_keys: ["summary", "overview", "acceptanceCriteria"],
      scrubbed_input: {
        title: s.title,
        rawText: s.rawText,
        issueType: s.issueType,
      },
    });
  }

  private buildRedTeamPrompt(s: ScrubbedCaptureInput): string {
    return JSON.stringify({
      instruction:
        "Audit the scrubbed engineering context for ambiguity, edge cases, or operational risks and return valid JSON.",
      expected_json_keys: ["riskNotes", "riskFlags"],
      scrubbed_input: {
        title: s.title,
        rawText: s.rawText,
      },
    });
  }

  private buildMergedPrompt(s: ScrubbedCaptureInput): string {
    return JSON.stringify({
      instruction:
        "Return valid JSON with summary (<=240 chars), overview, 3 acceptanceCriteria, riskNotes, and riskFlags.",
      expected_json_keys: ["summary", "overview", "acceptanceCriteria", "riskNotes", "riskFlags"],
      scrubbed_input: {
        title: s.title,
        rawText: s.rawText,
        issueType: s.issueType,
      },
    });
  }

  private judgeAndCompileAdf(
    scrubbed: ScrubbedCaptureInput,
    synth: SynthesizerLlmOutput | null,
    critic: RedTeamLlmOutput | null,
    modelUsed: string,
    circuitState: CircuitState,
    configWarnings: string[]
  ): HarvestOutput {
    const partialDegradation = synth === null || critic === null;
    const fallbackLines = scrubbed.rawText
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0);

    const summaryRaw = synth ? scrubText(synth.summary).text : scrubbed.title;
    const overviewRaw = synth
      ? scrubText(synth.overview).text
      : fallbackLines.slice(0, 3).join(" ") || scrubbed.rawText.slice(0, 500);

    const acceptanceCriteria = synth
      ? synth.acceptanceCriteria.map((c) => scrubText(c).text).slice(0, 6)
      : fallbackLines.length > 0
        ? fallbackLines.slice(0, 3).map((l) => `Verify requirement: ${l.slice(0, 180)}`)
        : [`Validate implementation for "${scrubbed.title.slice(0, 120)}".`];

    const riskNotes = critic
      ? critic.riskNotes.map((n) => scrubText(n).text).slice(0, 6)
      : ["Red-Team Critic timed out; perform manual edge-case verification during code review."];

    const riskFlags = [
      ...(critic ? critic.riskFlags.map((f) => scrubText(f).text).slice(0, 5) : []),
      ...(synth === null ? ["partial:synthesizer_unavailable"] : []),
      ...(critic === null ? ["partial:red_team_unavailable"] : []),
    ];

    const descriptionAdf = buildAdfDocument({
      modeBanner: partialDegradation
        ? "[PARTIAL LIVE MODE — Single-Agent Survival Validated by Deterministic ADF Judge]"
        : undefined,
      overview: overviewRaw,
      acceptanceCriteria,
      riskNotes,
      sourceUrl: scrubbed.sourceUrl,
    });

    return harvestOutputSchema.parse({
      mode: "live",
      partialDegradation,
      circuitState,
      modelUsed,
      configWarnings,
      redactionCount: scrubbed.redactionCount,
      summary: normalizeJiraSummary(summaryRaw, scrubbed.title),
      projectKey: scrubbed.projectKey,
      projectKeyError: scrubbed.projectKeyError,
      issueType: scrubbed.issueType,
      labels: scrubbed.labels,
      riskFlags,
      descriptionAdf,
    });
  }
}
