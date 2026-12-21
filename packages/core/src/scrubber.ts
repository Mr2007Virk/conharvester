// File: packages/core/src/scrubber.ts
export interface RawCaptureInput {
  title?: unknown;
  rawText?: unknown;
  sourceUrl?: unknown;
  projectKey?: unknown;
  issueType?: unknown;
  labels?: unknown;
}

export interface ScrubbedCaptureInput {
  title: string;
  rawText: string;
  sourceUrl?: string;
  projectKey: string | null;
  projectKeyError?: string;
  issueType: "Task" | "Bug" | "Story";
  labels: string[];
  redactionCount: number;
  contentFingerprint: string;
}

const MAX_REGEX_SAFETY_CAP = 100_000;
const MAX_SCRUBBED_BODY_CHARS = 12_000;
const REDACTED_MARKER_EXACT_RE = /^\[REDACTED_[A-Z_]+\]$/;
const CONTAINS_REDACTED_MARKER_RE = /\[REDACTED_[A-Z_]+\]/;

type SecretPattern = {
  re: RegExp;
  groupCount: number;
  replace: (match: string, ...groups: Array<string | undefined>) => string;
};

const SECRET_PATTERNS: ReadonlyArray<SecretPattern> = [
  {
    re: /-----BEGIN (?:[A-Z]+ ){0,4}PRIVATE KEY-----[\s\S]{1,8192}?-----END (?:[A-Z]+ ){0,4}PRIVATE KEY-----/g,
    groupCount: 0,
    replace: () => "[REDACTED_PRIVATE_KEY]",
  },
  {
    re: /-----BEGIN (?:[A-Z]+ ){0,4}PRIVATE KEY-----[\r\n]+[A-Za-z0-9+/=\r\n]{20,8192}/g,
    groupCount: 0,
    replace: () => "[REDACTED_PRIVATE_KEY]",
  },
  {
    re: /\b([a-z][a-z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/gi,
    groupCount: 3,
    replace: (_m, g1, _g2, g3) => `${g1 ?? ""}[REDACTED_URI_SECRET]${g3 ?? ""}`,
  },
  {
    re: /(["']?Authorization["']?\s*[:=]\s*["']?(?:Bearer|Basic)\s+)([^\s"',;]+)/gi,
    groupCount: 2,
    replace: (_m, g1) => `${g1 ?? ""}[REDACTED_AUTH_TOKEN]`,
  },
  {
    re: /(?<![\w.-])(["']?[\w.-]{0,40}(?:password|passwd|pwd|secret|token(?!s\b)|api[_-]?key|client[_-]?secret)[\w.-]{0,40}["']?\s*[:=]\s*)(?:"([^"\r\n]{1,256})"|'([^'\r\n]{1,256})'|([^\s"',;]{1,256}))/gi,
    groupCount: 4,
    replace: (_m, prefix, dq, sq) => {
      const p = prefix ?? "";
      if (dq !== undefined) return `${p}"[REDACTED_SECRET_VALUE]"`;
      if (sq !== undefined) return `${p}'[REDACTED_SECRET_VALUE]'`;
      return `${p}[REDACTED_SECRET_VALUE]`;
    },
  },
  {
    re: /\b(?:gsk_[A-Za-z0-9]{20,}|sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_API_KEY]",
  },
  {
    re: /\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_GITHUB_TOKEN]",
  },
  {
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_AWS_KEY]",
  },
  {
    re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_SLACK_TOKEN]",
  },
  {
    re: /\bATATT3xFfGF0[A-Za-z0-9_-]{20,}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_ATLASSIAN_TOKEN]",
  },
  {
    re: /\bAIza[0-9A-Za-z_-]{35}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_GOOGLE_KEY]",
  },
  {
    re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_JWT]",
  },
  {
    re: /\b[0-9a-fA-F]{32,}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_HEX_SECRET]",
  },
  {
    re: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_EMAIL]",
  },
  {
    re: /\b[A-Z]{5}[0-9]{4}[A-Z]\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_IN_PAN]",
  },
  {
    re: /(?<![\w])(?:\+91[\s-]?|91[\s-])[6-9]\d{4}[\s-]?\d{5}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_IN_PHONE]",
  },
  {
    re: /\b[2-9]\d{3}[\s-]?\d{4}[\s-]?\d{4}\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_IN_AADHAAR]",
  },
  {
    re: /\b(?:\+?\d{1,3}[\s-]?)?(?:\d{4}[\s-]\d{4}[\s-]\d{4}|\d{3}[\s-]\d{2}[\s-]\d{4})\b/g,
    groupCount: 0,
    replace: () => "[REDACTED_PII_ID]",
  },
];

export function fnv1aHashHex(input: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193);
  }
  return (hash >>> 0).toString(16).padStart(8, "0");
}

function bytesToHex(bytes: Uint8Array): string {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return hex;
}

export async function sha256Hex(input: string): Promise<string> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error("Web Crypto subtle API unavailable in current runtime");
  }
  const encoded = new TextEncoder().encode(input);
  const digestBuffer = await subtle.digest("SHA-256", encoded);
  return bytesToHex(new Uint8Array(digestBuffer));
}

export function shannonEntropy(token: string): number {
  if (token.length === 0) return 0;
  const freq = new Map<string, number>();
  for (const ch of token) {
    freq.set(ch, (freq.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const count of freq.values()) {
    const p = count / token.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function isPathLikeToken(word: string): boolean {
  if (!word.includes("/")) return false;
  const segments = word.split("/").filter(Boolean);
  if (segments.length < 2) return false;
  const wordLikeCount = segments.filter((s) => s.length <= 24 && /^[a-z0-9._-]+$/.test(s)).length;
  return wordLikeCount >= 2;
}

function isLikelyCodeIdentifier(word: string): boolean {
  if (/^[a-z0-9]+(?:[_-][a-z0-9]+)+$/i.test(word)) {
    const segments = word.split(/[_-]/);
    if (segments.length >= 3 && segments.every((s) => s.length <= 14)) {
      const alphaWordSegs = segments.filter((s) => /^[a-zA-Z]+$/.test(s) && s !== s.toUpperCase()).length;
      if (alphaWordSegs * 2 >= segments.length) {
        return true;
      }
    }
  }
  return false;
}

function isHighEntropySecretCandidate(word: string): boolean {
  if (word.length < 20) return false;
  if (REDACTED_MARKER_EXACT_RE.test(word) || CONTAINS_REDACTED_MARKER_RE.test(word)) {
    return false;
  }
  if (isLikelyCodeIdentifier(word)) return false;

  const hasLower = /[a-z]/.test(word);
  const hasUpper = /[A-Z]/.test(word);
  const digitCount = (word.match(/\d/g) ?? []).length;
  const hasDigit = digitCount > 0;
  const classCount = Number(hasLower) + Number(hasUpper) + Number(hasDigit);
  if (classCount < 2 || !hasDigit) return false;

  const H = shannonEntropy(word);
  if (word.length < 28) {
    return digitCount >= 3 && classCount === 3 && H >= 3.85;
  }
  return H >= 4.05;
}

export function scrubText(input: string): { text: string; redactions: number } {
  let redactions = 0;
  let out = input.length > MAX_REGEX_SAFETY_CAP ? input.slice(0, MAX_REGEX_SAFETY_CAP) : input;

  for (const { re, groupCount, replace } of SECRET_PATTERNS) {
    out = out.replace(re, (match, ...args) => {
      if (CONTAINS_REDACTED_MARKER_RE.test(match)) return match;
      redactions += 1;
      const groups = args.slice(0, groupCount) as Array<string | undefined>;
      return replace(match, ...groups);
    });
  }

  out = out.replace(/[A-Za-z0-9+/=_-]{20,}/g, (candidate) => {
    if (REDACTED_MARKER_EXACT_RE.test(candidate) || CONTAINS_REDACTED_MARKER_RE.test(candidate)) {
      return candidate;
    }
    if (isPathLikeToken(candidate)) {
      return candidate
        .split("/")
        .map((seg) => {
          if (isHighEntropySecretCandidate(seg)) {
            redactions += 1;
            return "[REDACTED_HIGH_ENTROPY]";
          }
          return seg;
        })
        .join("/");
    }
    if (isHighEntropySecretCandidate(candidate)) {
      redactions += 1;
      return "[REDACTED_HIGH_ENTROPY]";
    }
    return candidate;
  });

  return { text: out, redactions };
}

function truncatePreservingMarkers(scrubbed: string, maxChars: number): string {
  if (scrubbed.length <= maxChars) return scrubbed;
  const cut = scrubbed.slice(0, maxChars);
  const lastOpen = cut.lastIndexOf("[REDACTED_");
  if (lastOpen !== -1 && cut.indexOf("]", lastOpen) === -1) {
    return cut.slice(0, lastOpen).trimEnd();
  }
  return cut;
}

export function sanitizeUrl(rawUrl: unknown): string | undefined {
  if (typeof rawUrl !== "string" || !rawUrl.trim()) return undefined;
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") return undefined;
    parsed.username = "";
    parsed.password = "";
    parsed.search = "";
    parsed.hash = "";
    const scrubbedSegments = parsed.pathname
      .split("/")
      .map((seg) => {
        if (!seg) return "";
        const decoded = (() => {
          try {
            return decodeURIComponent(seg);
          } catch {
            return seg;
          }
        })();
        return encodeURIComponent(scrubText(decoded).text).replace(/%5B/g, "[").replace(/%5D/g, "]");
      });
    parsed.pathname = scrubbedSegments.join("/");
    return parsed.toString();
  } catch {
    return undefined;
  }
}

export function scrubPayload(raw: RawCaptureInput): ScrubbedCaptureInput {
  const rawTitle = typeof raw.title === "string" ? raw.title : "Captured Engineering Context";
  const rawBody = typeof raw.rawText === "string" ? raw.rawText : "";

  const titleRes = scrubText(rawTitle);
  const bodyRes = scrubText(rawBody);
  const truncatedTitle = truncatePreservingMarkers(titleRes.text, 200).trim();
  const truncatedBody = truncatePreservingMarkers(bodyRes.text, MAX_SCRUBBED_BODY_CHARS).trim();

  const allowedIssueTypes = new Set(["Task", "Bug", "Story"]);
  const issueType = allowedIssueTypes.has(String(raw.issueType))
    ? (String(raw.issueType) as "Task" | "Bug" | "Story")
    : "Task";

  const rawProjectKey = typeof raw.projectKey === "string" ? raw.projectKey.trim() : "";
  const validProjectKey = /^[A-Z][A-Z0-9_]{1,9}$/.test(rawProjectKey) ? rawProjectKey : null;
  const projectKeyError = validProjectKey
    ? undefined
    : "Required Jira projectKey missing or invalid (expected /^[A-Z][A-Z0-9_]{1,9}$/).";

  const labels = Array.isArray(raw.labels)
    ? raw.labels
        .filter((l): l is string => typeof l === "string")
        .map((l) => {
          const preSanitized = l.replace(/[^A-Za-z0-9_-]+/g, "-").replace(/^-+|-+$/g, "");
          const scrubbedLabel = scrubText(preSanitized).text.replace(/\[REDACTED_[A-Z_]+\]/g, "redacted");
          return truncatePreservingMarkers(scrubbedLabel, 32).replace(/^-+|-+$/g, "");
        })
        .filter((l) => l.length > 0)
        .slice(0, 8)
    : ["conharvester"];

  const cleanTitle =
    truncatedTitle.length >= 3
      ? truncatedTitle
      : truncatedTitle.length > 0
        ? `Issue: ${truncatedTitle}`
        : "Captured Engineering Context";
  const cleanBody = truncatedBody || "No engineering context body supplied.";
  const sourceUrl = sanitizeUrl(raw.sourceUrl);

  return {
    title: cleanTitle,
    rawText: cleanBody,
    sourceUrl,
    projectKey: validProjectKey,
    projectKeyError,
    issueType,
    labels: labels.length > 0 ? labels : ["conharvester"],
    redactionCount: titleRes.redactions + bodyRes.redactions,
    contentFingerprint: fnv1aHashHex(`${cleanTitle}\n${cleanBody}\n${sourceUrl ?? ""}`),
  };
}

export async function computeRequestHash(
  scrubbed: ScrubbedCaptureInput,
  modelKey: string
): Promise<string> {
  const canonical = JSON.stringify({
    t: scrubbed.title,
    r: scrubbed.rawText,
    u: scrubbed.sourceUrl ?? null,
    p: scrubbed.projectKey,
    i: scrubbed.issueType,
    l: scrubbed.labels,
    m: modelKey,
  });
  return sha256Hex(canonical);
}
