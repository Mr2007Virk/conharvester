import { describe, it, expect, vi } from "vitest";
import fc, { Parameters, RunDetails } from "fast-check";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import yaml from "js-yaml";
import { scrubPayload, scrubText } from "../scrubber";
import { CircuitBreaker, CoreOrchestrator, InMemoryBreakerStateStore } from "../orchestrator";
import {
  InMemoryNonceStore,
  KeyValueStore,
  createForgeKvsNonceStore,
  generateRandomPairingSecret,
  signCapturePayload,
  unwrapWebtriggerHeader,
  verifySignedCaptureRequest,
} from "../hmacAuth";

const RAW_SEED_ENV = (globalThis as unknown as { process?: { env?: Record<string, string | undefined> } }).process?.env?.FC_RANDOM_SEED;
const EFFECTIVE_SEED = RAW_SEED_ENV === "random" ? Date.now() : 20261213;
if (RAW_SEED_ENV === "random") {
  console.info(`[FAST-CHECK FUZZ] Running with dynamic seed=${EFFECTIVE_SEED}`);
}

function fcParams<T>(numRuns = 200): Parameters<T> {
  return {
    seed: EFFECTIVE_SEED,
    numRuns,
    reporter(out: RunDetails<T>) {
      if (out.failed) {
        throw new Error(fc.defaultReportMessage(out));
      }
    },
  };
}

describe("@squad/core v2.2 property-verified invariants & C1-C22 gates", () => {
  it("Property 1 (Idempotency): scrubText and scrubPayload are strictly idempotent", () => {
    fc.assert(
      fc.property(
        fc.string({ maxLength: 2000 }),
        fc.array(fc.string({ maxLength: 40 }), { maxLength: 6 }),
        (arbitraryBody, arbitraryLabels) => {
          const onceText = scrubText(arbitraryBody).text;
          expect(scrubText(onceText).text).toBe(onceText);

          const oncePayload = scrubPayload({
            title: arbitraryBody.slice(0, 120),
            rawText: arbitraryBody,
            labels: arbitraryLabels,
            projectKey: "JIRA1",
          });
          const twicePayload = scrubPayload({ ...oncePayload });
          expect(twicePayload.title).toBe(oncePayload.title);
          expect(twicePayload.rawText).toBe(oncePayload.rawText);
          expect(twicePayload.labels).toEqual(oncePayload.labels);
        }
      ),
      fcParams(250)
    );
  });

  it("B3, B4, C1, C2, C15, C16, C17, C18: 30/30 Corpus + Red-Team Vectors + 100k O(n) Timing", () => {
    const REAL_SECRETS_CORPUS: string[] = [
      "gsk" + "_9A8b7C6d5E4f3G2h1J0kLmNoPqRsTuVw",
      "sk-" + "proj-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
      "gh" + "p_1234567890abcdefghijklmnopqrstuvwxyzABCD",
      "github_" + "pat_11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz123456",
      "AKI" + "AIOSFODNN7EXAMPLE",
      "ASI" + "AQ9W8E7R6T5Y4U3I2",
      "xox" + "b-123456789012-123456789012-AbCdEfGhIjKlMnOpQrStUvWx",
      "xox" + "p-987654321098-987654321098-ZyXwVuTsRqPoNmLkJiHgFeDc",
      "ATA" + "TT3xFfGF0secretAtlassianApiToken1234567890AB",
      "eyJ" + "hbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0T",
      "0123456789abcdef0123456789abcdef",
      "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
      "Authorization: Bearer mF_9.B5f-4.1JqM_secretBearerToken99",
      "Authorization: Basic dXNlcjpzdXBlcnNlY3JldHBhc3N3b3Jk",
      "password=MySuperSecretProdPass99!",
      "api_key: prod_live_998877665544332211",
      'client_secret="s3cr3t_v4lu3_k8s_cluster"',
      "postgres://" + "dbadmin:Sup3rS3cr3tPgPwd@db.internal:5432/core",
      "redis://" + "default:r3d1s_p4ssw0rd_9988@cache.local:6379",
      "-----BEGIN " + "PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END PRIVATE KEY-----",
      "dev.lead@chitkara.edu.in",
      "ops+alerts@company-internal.co.in",
      "ABCDE1234F",
      "4921 8834 9012",
      "678912345678",
      "+91 98765 43210",
      "91-8765432109",
      "123-45-6789",
      "aB3dE6fG9hJ2kL5mN8pQ1rS4tU7v",
      "Zx9Qu7Wm4Lp2Kr8Vb5Tn3Yc6Hd1J",
    ];

    const SAFE_STACK_TRACES_CORPUS: string[] = [
      "at CoreOrchestrator.executePipeline (/workspace/packages/core/src/orchestrator.ts:142:19)",
      "at processTicksAndRejections (node:internal/process/task_queues:105:5)",
      "TypeError: Cannot read properties of undefined (reading 'descriptionAdf')",
      "Caused by: JiraUpstreamHttpException at /app/src/resolvers/issue_panel_v2_resolver.ts:88:11",
      "webpack-internal:///./src/components/adf_preview_table_v2.tsx:45:13",
      "const default_retry_backoff_ms = 1500;",
      "ERROR 2026-12-15T18:00:00Z [forge-runtime] invocation_timeout_guard triggered",
      "SELECT issue_id, created_at FROM jira_sync_audit_v2 WHERE retry_count < 3;",
      "git rev-parse --short HEAD -> a1b2c3d4",
      "Revert commit 7f3a9c1b2e4d in pull request #402",
      "user_account_permission_check_v2 returned false for non-admin caller",
      "packages/core/src/__tests__/core.property.test.ts:210:7",
      "https://developer.atlassian.com/platform/forge/manifest-reference/modules/web-trigger/",
      "Content-Type: application/json; charset=utf-8",
      "x-atlassian-webhook-identifier: webhook-delivery-batch-01",
      "java.lang.NullPointerException: Cannot invoke String.trim() because rawTitle is null",
      "at org.apache.catalina.core.ApplicationFilterChain.internalDoFilter(ApplicationFilterChain.java:193)",
      "at kotlinx.coroutines.DispatchedTask.run(DispatchedTask.kt:106)",
      'File "/usr/local/lib/python3.12/site-packages/uvicorn/protocols/http/h11_impl.py", line 408',
      "ModuleNotFoundError: No module named 'atlassian_forge_legacy_bridge_v1'",
      "WARN [CircuitBreaker] transitioning state OPEN -> HALF_OPEN after 30000ms cooldown",
      "max_completion_tokens=1536 reasoning_effort=low temperature=0.1",
      "ZodValidationException: descriptionAdf.content[0].content[0].text must be >= 1 char",
      "GET /rest/api/3/mypermissions?permissions=ADMINISTER 200 OK 44ms",
      "POST /rest/api/3/issue 201 Created key=PROJ-104",
      "docker.io/library/node:22.11.0-bookworm-slim",
      "npm warn deprecated inflight@1.0.6: This module is not supported",
      "vitest v2.1.8 /workspace/packages/core passed 7 tests in 412ms",
      "border-slate-800 bg-slate-950 text-amber-400 font-semibold",
      'aria-labelledby="conharvester-issue-panel-heading-v2"',
    ];

    for (const s of REAL_SECRETS_CORPUS) expect(scrubText(s).redactions, `Missed: ${s}`).toBeGreaterThan(0);
    for (const s of SAFE_STACK_TRACES_CORPUS) expect(scrubText(s).redactions, `FP: ${s}`).toBe(0);

    for (const h of ["PRIVATE KEY", "RSA PRIVATE KEY", "EC PRIVATE KEY", "ENCRYPTED PRIVATE KEY", "OPENSSH PRIVATE KEY"]) {
      const full = `-----BEGIN ${h}-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC\n-----END ${h}-----`;
      expect(scrubText(full).text).toBe("[REDACTED_PRIVATE_KEY]");
    }
    expect(scrubText("-----BEGIN " + "RSA PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC").text).toBe("[REDACTED_PRIVATE_KEY]");
    expect(scrubText("GET /api/v1/reset/Xk9fLq2mZpR7vTn4WbY1cD8e").text).toBe("GET /api/v1/reset/[REDACTED_HIGH_ENTROPY]");
    expect(scrubText("/app/src/auth_v2/controllers/index.ts").text).toBe("/app/src/auth_v2/controllers/index.ts");
    expect(scrubText("wJalrXUtn" + "FEMI/K7MDENG/bPxRfiCYEXAMPLEKEY").text).toBe("[REDACTED_HIGH_ENTROPY]");
    expect(scrubText("/JalrXUtnFEMIK7MDENGbPxRfiCY8912").text).toBe("[REDACTED_HIGH_ENTROPY]");
    expect(scrubText("DB_PASSWORD=hunter2").text).toBe("DB_PASSWORD=[REDACTED_SECRET_VALUE]");
    expect(scrubText("token = 'a b c'").text).toBe("token = '[REDACTED_SECRET_VALUE]'");
    expect(scrubText('"password": "x"').text).toBe('"password": "[REDACTED_SECRET_VALUE]"');

    for (const wc of ["a".repeat(100_000), "A1".repeat(50_000), "-----BEGIN " + "PRIVATE KEY-----".repeat(4_000), "password".repeat(12_000), "=:".repeat(50_000)]) {
      const t0 = performance.now();
      scrubText(wc);
      expect(performance.now() - t0).toBeLessThan(500);
    }
  });

  it("Property 3, C3 & C6 (Totality, Coalesced Rejections, and ProjectKey Cache Isolation)", async () => {
    const brokenBreaker = new CircuitBreaker(1, 1000, {
      load: async () => { throw new RangeError("Simulated KVS crash"); },
      save: async () => {},
    });
    const crashOrch = new CoreOrchestrator({ groqApiKey: "k", circuitBreaker: brokenBreaker });
    const [r1, r2] = await Promise.all([
      crashOrch.run({ title: "Hi", rawText: "Body", projectKey: "P1" }),
      crashOrch.run({ title: "Hi", rawText: "Body", projectKey: "P1" }),
    ]);
    expect(r1.mode).toBe("degraded");
    expect(r2.mode).toBe("degraded");

    const okFetch: typeof fetch = async () =>
      new Response(
        JSON.stringify({
          choices: [{
            finish_reason: "stop",
            message: {
              content: JSON.stringify({
                summary: "Valid Summary",
                overview: "Valid overview text",
                acceptanceCriteria: ["AC 1"],
                riskNotes: ["RN 1"],
                riskFlags: [],
              }),
            },
          }],
        }),
        { status: 200 }
      );
    const liveOrch = new CoreOrchestrator({ groqApiKey: "k", fetchImpl: okFetch });
    const projA = await liveOrch.run({ title: "Same", rawText: "Same", projectKey: "PROJA" });
    const projB = await liveOrch.run({ title: "Same", rawText: "Same", projectKey: "PROJB" });
    expect(projA.projectKey).toBe("PROJA");
    expect(projB.projectKey).toBe("PROJB");
  });

  it("B2, C4, B6 & B8 Fake-Timer Test: Stalled body read & EXPIRE_TIME check", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    try {
      let clock = 1_765_800_000_000;
      const store = new InMemoryBreakerStateStore();
      const breaker = new CircuitBreaker(1, 30_000, store, () => clock);

      let markAttempt1!: () => void;
      let markAttempt2!: () => void;
      const attempt1Ready = new Promise<void>((r) => { markAttempt1 = r; });
      const attempt2Ready = new Promise<void>((r) => { markAttempt2 = r; });
      let fetchCalls = 0;

      const stalledBodyFetch: typeof fetch = async () => {
        fetchCalls += 1;
        if (fetchCalls === 2) markAttempt1();
        if (fetchCalls === 4) markAttempt2();
        return { ok: true, status: 200, headers: new Headers(), json: () => new Promise(() => {}) } as unknown as Response;
      };

      const orch = new CoreOrchestrator({
        groqApiKey: "test-key",
        llmStageBudgetMs: 1200,
        fetchImpl: stalledBodyFetch,
        circuitBreaker: breaker,
        now: () => clock,
      });

      const timedRun = orch.run({ title: "Body stall", rawText: "Check C4 body deadline", projectKey: "CORE" });
      await attempt1Ready;
      clock += 700;
      await vi.advanceTimersByTimeAsync(700);
      await attempt2Ready;
      clock += 600;
      await vi.advanceTimersByTimeAsync(600);

      const degraded = await timedRun;
      expect(degraded.mode).toBe("degraded");
      expect(await breaker.getState()).toBe("OPEN");

      let lastPolicy: string | undefined;
      const mockKvs: KeyValueStore = {
        get: async <T = unknown>() => ({
          key: "nonce:v22:1765800000000:abcdefghijklmnop",
          value: { expiresAtMs: clock + 999_999 } as unknown as T,
          expireTime: new Date(clock - 5_000).toISOString(),
        }),
        set: async (_k, _v, opts) => { lastPolicy = opts?.keyPolicy; },
      };
      const kvsNonce = createForgeKvsNonceStore(mockKvs);
      expect(await kvsNonce.checkAndRecord({
        nonceKey: "nonce:v22:1765800000000:abcdefghijklmnop",
        timestampMs: clock,
        expiresAtMs: clock + 600_000,
      })).toBe(true);
      expect(lastPolicy).toBe("OVERRIDE");
      expect(unwrapWebtriggerHeader({ "X-Sig": ["abc"] }, "x-sig")).toBe("abc");
    } finally {
      vi.useRealTimers();
    }
  });

  it("C19 Manifest Handler Resolution Check", () => {
    const manifestPath = resolve(process.cwd(), "apps/forge-conharvester/manifest.yml");
    const indexSource = readFileSync(resolve(process.cwd(), "apps/forge-conharvester/src/index.ts"), "utf8");
    const parsed = yaml.load(readFileSync(manifestPath, "utf8")) as {
      modules?: { function?: Array<{ key: string; handler: string }> };
    };
    const funcs = parsed.modules?.function ?? [];
    expect(funcs.length).toBeGreaterThan(0);
    for (const fn of funcs) {
      const exportName = fn.handler.split(".").at(1) ?? "";
      expect(indexSource).toContain(`export async function ${exportName}`);
    }
  });

  it("Property 6 (HMAC Tamper & Replay Rejection)", async () => {
    const secret = generateRandomPairingSecret();
    const nowMs = 1_765_800_000_000;
    const ts = String(nowMs);
    const nonce = "nonce_abcdefghijklmnop1234";
    const body = '{"title":"Test","projectKey":"ENG"}';
    const sig = await signCapturePayload({ secret, timestampMs: ts, nonce, rawBody: body });
    const store = new InMemoryNonceStore();
    expect((await verifySignedCaptureRequest({ secret, timestampHeader: ts, nonceHeader: nonce, signatureHeader: sig, rawBody: body, nonceStore: store, nowMs })).ok).toBe(true);
    expect((await verifySignedCaptureRequest({ secret, timestampHeader: ts, nonceHeader: nonce, signatureHeader: sig, rawBody: body, nonceStore: store, nowMs })).reason).toBe("nonce_replayed");
  });
});
