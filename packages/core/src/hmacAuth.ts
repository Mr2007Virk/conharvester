// File: packages/core/src/hmacAuth.ts
export const KVS_EXPIRE_TIME_FIELD = "EXPIRE_TIME" as const;

export interface KvsGetOptions {
  metadataFields?: ReadonlyArray<typeof KVS_EXPIRE_TIME_FIELD | "CREATED_AT" | "UPDATED_AT">;
}

export interface KvsTtlOptions {
  ttl?: {
    unit: "SECONDS" | "MINUTES" | "HOURS" | "DAYS";
    value: number;
  };
  keyPolicy?: "OVERRIDE" | "FAIL_IF_EXISTS";
}

export interface KvsGetWithMetadataResult<T> {
  key: string;
  value: T;
  expireTime?: string;
}

export interface KeyValueStore {
  get<T = unknown>(key: string, options?: KvsGetOptions): Promise<T | KvsGetWithMetadataResult<T> | undefined>;
  set<T = unknown>(key: string, value: T, options?: KvsTtlOptions): Promise<void>;
  getSecret?<T = string>(key: string): Promise<T | undefined>;
  setSecret?<T = string>(key: string, value: T, options?: KvsTtlOptions): Promise<void>;
}

export interface NonceStore {
  checkAndRecord(params: {
    nonceKey: string;
    timestampMs: number;
    expiresAtMs: number;
  }): Promise<boolean>;
}

export class InMemoryNonceStore implements NonceStore {
  private readonly entries = new Map<string, number>();

  public async checkAndRecord(params: {
    nonceKey: string;
    timestampMs: number;
    expiresAtMs: number;
  }): Promise<boolean> {
    const now = params.timestampMs;
    for (const [k, exp] of this.entries.entries()) {
      if (exp <= now) this.entries.delete(k);
    }
    if (this.entries.has(params.nonceKey)) {
      return false;
    }
    this.entries.set(params.nonceKey, params.expiresAtMs);
    return true;
  }
}

export function createForgeKvsNonceStore(kvs: KeyValueStore): NonceStore {
  return {
    async checkAndRecord({ nonceKey, timestampMs, expiresAtMs }) {
      const existing = await kvs.get<{ expiresAtMs: number }>(nonceKey, {
        metadataFields: [KVS_EXPIRE_TIME_FIELD],
      });

      let hasExpiredInKvs = false;
      if (existing !== undefined) {
        const asMeta = existing as KvsGetWithMetadataResult<{ expiresAtMs?: number }>;
        const isoExpire = typeof asMeta.expireTime === "string" ? Date.parse(asMeta.expireTime) : NaN;
        if (!Number.isNaN(isoExpire)) {
          if (isoExpire > timestampMs) {
            return false;
          }
          hasExpiredInKvs = true;
        } else {
          const rawVal = ("value" in asMeta && asMeta.value ? asMeta.value : existing) as {
            expiresAtMs?: number;
          };
          if (typeof rawVal.expiresAtMs === "number" && rawVal.expiresAtMs > timestampMs) {
            return false;
          }
          hasExpiredInKvs = true;
        }
      }

      try {
        await kvs.set(
          nonceKey,
          { recordedAtMs: timestampMs, expiresAtMs },
          {
            ttl: { unit: "MINUTES", value: 15 },
            keyPolicy: hasExpiredInKvs ? "OVERRIDE" : "FAIL_IF_EXISTS",
          }
        );
        return true;
      } catch {
        return false;
      }
    },
  };
}

const PAIRING_SECRET_KVS_KEY = "install:pairing_secret:v22";

export function unwrapWebtriggerHeader(
  headers: Record<string, string | string[] | undefined> | undefined,
  targetName: string
): string | undefined {
  if (!headers) return undefined;
  const wanted = targetName.toLowerCase();
  for (const [key, val] of Object.entries(headers)) {
    if (key.toLowerCase() === wanted) {
      const raw = Array.isArray(val) ? val[0] : val;
      return typeof raw === "string" ? raw.trim() : undefined;
    }
  }
  return undefined;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function constantTimeEqualBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  }
  return diff === 0;
}

export function generateRandomPairingSecret(): string {
  const randomBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(randomBytes);
  return bytesToHex(randomBytes);
}

export async function getOrCreateInstallPairingSecret(kvs: KeyValueStore): Promise<string> {
  const existing = kvs.getSecret
    ? await kvs.getSecret<string>(PAIRING_SECRET_KVS_KEY)
    : ((await kvs.get<string>(PAIRING_SECRET_KVS_KEY)) as string | undefined);
  if (typeof existing === "string" && existing.length >= 64) {
    return existing;
  }
  const fresh = generateRandomPairingSecret();
  if (kvs.setSecret) {
    try {
      await kvs.setSecret(PAIRING_SECRET_KVS_KEY, fresh, { keyPolicy: "FAIL_IF_EXISTS" });
      return fresh;
    } catch {
      const winner = kvs.getSecret ? await kvs.getSecret<string>(PAIRING_SECRET_KVS_KEY) : ((await kvs.get<string>(PAIRING_SECRET_KVS_KEY)) as string | undefined);
      if (typeof winner === "string" && winner.length >= 64) return winner;
      throw new Error("pairing_secret_init_conflict");
    }
  } else {
    await kvs.set(PAIRING_SECRET_KVS_KEY, fresh);
    return fresh;
  }
}

export async function rotateInstallPairingSecret(kvs: KeyValueStore): Promise<string> {
  const rotated = generateRandomPairingSecret();
  if (kvs.setSecret) {
    await kvs.setSecret(PAIRING_SECRET_KVS_KEY, rotated);
  } else {
    await kvs.set(PAIRING_SECRET_KVS_KEY, rotated);
  }
  return rotated;
}

export async function signCapturePayload(params: {
  secret: string;
  timestampMs: number | string;
  nonce: string;
  rawBody: string;
}): Promise<string> {
  const enc = new TextEncoder();
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    enc.encode(params.secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const canonical = `${params.timestampMs}.${params.nonce}.${params.rawBody}`;
  const sigBuffer = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, enc.encode(canonical));
  return bytesToHex(new Uint8Array(sigBuffer));
}

export async function verifySignedCaptureRequest(params: {
  secret: string;
  timestampHeader: string | undefined;
  nonceHeader: string | undefined;
  signatureHeader: string | undefined;
  rawBody: string;
  nonceStore: NonceStore;
  nowMs?: number;
  maxSkewMs?: number;
}): Promise<{ ok: boolean; reason?: string }> {
  const { secret, timestampHeader, nonceHeader, signatureHeader, rawBody, nonceStore } = params;

  if (!secret || secret.length < 32) {
    return { ok: false, reason: "invalid_install_secret" };
  }
  if (!timestampHeader || !nonceHeader || !signatureHeader) {
    return { ok: false, reason: "missing_hmac_headers" };
  }
  if (!/^\d{10,15}$/.test(timestampHeader)) {
    return { ok: false, reason: "malformed_timestamp" };
  }

  const ts = Number(timestampHeader);
  const now = params.nowMs ?? Date.now();
  const maxSkew = params.maxSkewMs ?? 300_000;
  if (!Number.isSafeInteger(ts) || Math.abs(now - ts) > maxSkew) {
    return { ok: false, reason: "timestamp_out_of_window" };
  }

  if (!/^[A-Za-z0-9_-]{16,128}$/.test(nonceHeader)) {
    return { ok: false, reason: "nonce_invalid_format" };
  }

  const providedSigBytes = hexToBytes(signatureHeader);
  if (!providedSigBytes || providedSigBytes.length !== 32) {
    return { ok: false, reason: "invalid_hmac_signature" };
  }

  const expectedHex = await signCapturePayload({
    secret,
    timestampMs: timestampHeader,
    nonce: nonceHeader,
    rawBody,
  });
  const expectedSigBytes = hexToBytes(expectedHex);
  if (!expectedSigBytes || !constantTimeEqualBytes(providedSigBytes, expectedSigBytes)) {
    return { ok: false, reason: "invalid_hmac_signature" };
  }

  const nonceKey = `nonce:v22:${timestampHeader}:${nonceHeader}`;
  const recorded = await nonceStore.checkAndRecord({
    nonceKey,
    timestampMs: now,
    expiresAtMs: now + maxSkew * 2,
  });

  if (!recorded) {
    return { ok: false, reason: "nonce_replayed" };
  }

  return { ok: true };
}
