import Resolver from "@forge/resolver";
import api, { fetch as forgeFetch, route } from "@forge/api";
import { kvs, MetadataField } from "@forge/kvs";
import {
  CircuitBreaker,
  CoreOrchestrator,
  KeyValueStore,
  createForgeKvsBreakerStore,
  createForgeKvsNonceStore,
  getOrCreateInstallPairingSecret,
  rotateInstallPairingSecret,
  unwrapWebtriggerHeader,
  verifySignedCaptureRequest,
} from "@squad/core";

export interface ForgeWebTriggerRequest {
  headers?: Record<string, string | string[] | undefined>;
  body?: string;
}

export interface ForgeWebTriggerResponse {
  statusCode: number;
  headers: Record<string, string[]>;
  body: string;
}

const forgeKvsAdapter: KeyValueStore = {
  get: <T = unknown>(key: string, options?: { metadataFields?: ReadonlyArray<string> }) =>
    (options?.metadataFields
      ? kvs.get<T>(key, { metadataFields: [MetadataField.EXPIRE_TIME] })
      : kvs.get<T>(key)) as Promise<T | undefined>,
  set: (key, value, options) => kvs.set(key, value as never, options),
  getSecret: <T = string>(key: string) => kvs.getSecret<T>(key),
  setSecret: (key, value, options) => kvs.setSecret(key, value as never, options),
};

const forgeFetchAdapter: typeof fetch = (input, init) =>
  forgeFetch(String(input), {
    method: init?.method,
    headers: init?.headers as Record<string, string>,
    body: typeof init?.body === "string" ? init.body : undefined,
  }) as unknown as Promise<Response>;

const orchestrator = new CoreOrchestrator({
  fetchImpl: forgeFetchAdapter,
  enableWarmModelCheck: false,
  circuitBreaker: new CircuitBreaker(3, 30_000, createForgeKvsBreakerStore({
    get: <T = unknown>(k: string): Promise<T | undefined> => kvs.get<T>(k) as Promise<T | undefined>,
    set: <T = unknown>(k: string, v: T): Promise<void> => kvs.set(k, v as never),
  })),
});

async function resolveProjectIssueType(
  projectKey: string,
  preferredName: string
): Promise<{ ok: boolean; issueTypeId?: string }> {
  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/project/${projectKey}`, { headers: { Accept: "application/json" } });
  if (!res.ok) return { ok: false };
  const proj = (await res.json()) as {
    issueTypes?: Array<{ id: string; name: string; subtask?: boolean }>;
  };
  const standard = (proj.issueTypes ?? []).filter((t) => !t.subtask);
  const exact = standard.find((t) => t.name.toLowerCase() === preferredName.toLowerCase());
  const taskFallback = standard.find((t) => t.name.toLowerCase() === "task");
  const chosen = exact ?? taskFallback ?? standard[0];
  return { ok: true, issueTypeId: chosen?.id };
}

async function assertCallerIsJiraAdmin(): Promise<void> {
  const res = await api
    .asUser()
    .requestJira(route`/rest/api/3/mypermissions?permissions=ADMINISTER,SYSTEM_ADMIN`);
  if (!res.ok) throw new Error("admin_permission_check_failed");
  const data = (await res.json()) as { permissions?: Record<string, { havePermission?: boolean }> };
  const isAdmin =
    Boolean(data.permissions?.ADMINISTER?.havePermission) ||
    Boolean(data.permissions?.SYSTEM_ADMIN?.havePermission);
  if (!isAdmin) throw new Error("forbidden_requires_jira_admin");
}

async function handleUiAction(payload: Record<string, unknown>) {
  const result = await orchestrator.run(payload);
  if (!result.projectKey) {
    return { ok: false, error: result.projectKeyError ?? "Target projectKey is required.", result };
  }
  if (payload.commitIssue === true) {
    const projCheck = await resolveProjectIssueType(result.projectKey, result.issueType);
    if (!projCheck.ok) {
      return { ok: false, error: `Project "${result.projectKey}" not found or inaccessible.`, result };
    }
    const createRes = await api.asUser().requestJira(route`/rest/api/3/issue`, {
      method: "POST",
      headers: { Accept: "application/json", "Content-Type": "application/json" },
      body: JSON.stringify({
        fields: {
          project: { key: result.projectKey },
          summary: result.summary,
          issuetype: projCheck.issueTypeId ? { id: projCheck.issueTypeId } : { name: result.issueType },
          labels: result.labels,
          description: result.descriptionAdf,
        },
      }),
    });
    let issueBody: unknown = null;
    try {
      issueBody = await createRes.json();
    } catch {
      issueBody = { error: "non_json_jira_response" };
    }
    return { ok: createRes.ok, status: createRes.status, issue: issueBody, result };
  }
  return { ok: true, result };
}

const uiResolverInstance = new Resolver();
uiResolverInstance.define("harvest", async (req) => handleUiAction((req.payload ?? {}) as Record<string, unknown>));

const adminResolverInstance = new Resolver();
adminResolverInstance.define("adminAction", async (req) => {
  await assertCallerIsJiraAdmin();
  const payload = (req.payload ?? {}) as { action?: string };
  if (payload.action === "health") {
    const availableModels = await orchestrator.verifyAvailableModels(2000);
    const circuitState = await orchestrator.breaker.getState();
    return { availableModels, circuitState };
  }
  if (payload.action === "rotate") {
    return { pairingSecret: await rotateInstallPairingSecret(forgeKvsAdapter) };
  }
  return { pairingSecret: await getOrCreateInstallPairingSecret(forgeKvsAdapter) };
});

export async function uiResolver(req: unknown, context?: unknown) {
  const fn = uiResolverInstance.getDefinitions() as (r: unknown, c?: unknown) => Promise<unknown>;
  return fn(req, context);
}

export async function adminResolver(req: unknown, context?: unknown) {
  const fn = adminResolverInstance.getDefinitions() as (r: unknown, c?: unknown) => Promise<unknown>;
  return fn(req, context);
}

export async function rovoActionHandler(payload: Record<string, unknown>) {
  return handleUiAction({ ...payload, commitIssue: true });
}

export async function signedCaptureHandler(req: ForgeWebTriggerRequest): Promise<ForgeWebTriggerResponse> {
  const secret = await getOrCreateInstallPairingSecret(forgeKvsAdapter);
  const auth = await verifySignedCaptureRequest({
    secret,
    timestampHeader: unwrapWebtriggerHeader(req.headers, "x-conharvester-timestamp"),
    nonceHeader: unwrapWebtriggerHeader(req.headers, "x-conharvester-nonce"),
    signatureHeader: unwrapWebtriggerHeader(req.headers, "x-conharvester-signature"),
    rawBody: req.body ?? "",
    nonceStore: createForgeKvsNonceStore(forgeKvsAdapter),
  });
  if (!auth.ok) {
    return { statusCode: 401, headers: { "Content-Type": ["application/json"] }, body: JSON.stringify({ error: "unauthorized" }) };
  }
  let parsed: Record<string, unknown>;
  try {
    const raw = JSON.parse(req.body ?? "{}") as unknown;
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      return { statusCode: 400, headers: { "Content-Type": ["application/json"] }, body: JSON.stringify({ error: "invalid_json_object" }) };
    }
    parsed = raw as Record<string, unknown>;
  } catch {
    return { statusCode: 400, headers: { "Content-Type": ["application/json"] }, body: JSON.stringify({ error: "malformed_json" }) };
  }
  const result = await orchestrator.run(parsed);
  return { statusCode: 200, headers: { "Content-Type": ["application/json"] }, body: JSON.stringify(result) };
}
