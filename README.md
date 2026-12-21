# ConHarvester — Pre-Scrubbed Spec & Jira v3 ADF Judge (v2.2)

Atlassian Forge (**Jira Issue Panel**, **Jira Admin Page**, **Rovo Agent Action**, and **HMAC Signed Webtrigger**) application that deterministically scrubs credentials and PII from raw engineering logs **before** LLM network egress, runs dual-stage Groq specification synthesis + adversarial Red-Team review under an `@forge/kvs` circuit breaker, and creates schema-verified Jira Cloud v3 ADF issues.

---

## Architecture Highlights

1. **Zero-Node Browser & Forge Core (`packages/core`)**
   - `scrubber.ts`: Deterministic `O(n)` pre-network scrubber (100k hard cap -> known-format secret & PII redaction + calibrated Shannon entropy -> marker-safe 12k truncation). Preserves stack-trace paths (`/app/src/...`) while redacting API keys, PEM blocks, Bearer/URI secrets, emails, and PAN/Aadhaar/+91 PII.
   - `orchestrator.ts`: Parallel Synthesizer + Red-Team Groq pipeline (`openai/gpt-oss-120b` -> `openai/gpt-oss-20b` fallback) bounded by hard `Promise.race` timers (Forge 25s runtime-safe) and a single-read `@forge/kvs` 3-state circuit breaker (`CLOSED` / `OPEN` / `HALF_OPEN`). Degrades deterministically on upstream faults.
   - `adfAndSchemas.ts`: Strict Zod schemas compiling outputs into valid Jira Cloud v3 Atlassian Document Format (ADF).
   - `hmacAuth.ts`: Web Crypto HMAC-SHA256 request verification with atomic `FAIL_IF_EXISTS` + `EXPIRE_TIME` replay protection in `@forge/kvs`.

2. **Atlassian Forge App (`apps/forge-conharvester`)**
   - `jira:issuePanel`: Interactive preview & 1-click verified Jira issue creation (`asUser()`).
   - `jira:adminPage`: Jira-Admin-gated pairing secret provisioning/rotation (`kvs.setSecret`) and live Groq model health check.
   - `rovo:agent` + `action`: Conversational Rovo spec & risk judge action.
   - `webtrigger`: `urlFormat: v2` signed capture ingestion endpoint.

---

## Verification & Property-Based Testing

```bash
npm install
npm run ci:verify
```

---

## Security, Privacy & Data Egress Disclosure

- **External Egress Endpoint:** `https://api.groq.com` (`permissions.external.fetch.backend` in `manifest.yml`). Only scrubbed engineering context is transmitted; when degraded or missing an API key, zero external requests are made.
- **Pre-Network Deterministic Scrubbing:** All pasted or ingested text passes synchronously through `@squad/core` using known-format rules plus best-effort entropy prior to any network call or Jira API write (40-char git SHAs and 64-char hex digests are redacted by the 32+ hex rule; 7-12 char short SHAs are preserved).
- **Personal Data Storage:** ConHarvester **does not store personal data**. `@forge/kvs` stores only aggregate circuit-breaker state (`circuit:groq:v22`), short-lived cryptographic replay nonces (15-minute TTL), and an encrypted per-install HMAC pairing secret (`kvs.setSecret`) accessible strictly to Jira Administrators.
- **Support & Issue Reporting:** Open an issue at https://github.com/Mr2007Virk/conharvester/issues
