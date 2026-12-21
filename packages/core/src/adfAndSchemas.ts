// File: packages/core/src/adfAndSchemas.ts
import { z } from "zod";

export const adfTextNodeSchema = z.object({
  type: z.literal("text"),
  text: z.string().min(1),
  marks: z.array(z.object({ type: z.enum(["strong", "em", "code"]) })).optional(),
});

export const adfParagraphSchema = z.object({
  type: z.literal("paragraph"),
  content: z.array(adfTextNodeSchema).min(1),
});

export const adfHeadingSchema = z.object({
  type: z.literal("heading"),
  attrs: z.object({
    level: z.union([z.literal(1), z.literal(2), z.literal(3)]),
  }),
  content: z.array(adfTextNodeSchema).min(1),
});

export const adfBulletListSchema = z.object({
  type: z.literal("bulletList"),
  content: z
    .array(
      z.object({
        type: z.literal("listItem"),
        content: z.array(adfParagraphSchema).min(1),
      })
    )
    .min(1),
});

export const adfDocumentSchema = z.object({
  version: z.literal(1),
  type: z.literal("doc"),
  content: z.array(z.union([adfHeadingSchema, adfParagraphSchema, adfBulletListSchema])).min(1),
});

export type AdfDocument = z.infer<typeof adfDocumentSchema>;

export const synthesizerLlmSchema = z.object({
  summary: z.string().min(3).max(400),
  overview: z.string().min(5).max(4000),
  acceptanceCriteria: z.array(z.string().min(1)).min(1).max(8),
});

export type SynthesizerLlmOutput = z.infer<typeof synthesizerLlmSchema>;

export const redTeamLlmSchema = z.object({
  riskNotes: z.array(z.string().min(1)).max(8),
  riskFlags: z.array(z.string().min(1)).max(8),
});

export type RedTeamLlmOutput = z.infer<typeof redTeamLlmSchema>;

export const harvestOutputSchema = z.object({
  mode: z.enum(["live", "degraded"]),
  partialDegradation: z.boolean(),
  circuitState: z.enum(["CLOSED", "OPEN", "HALF_OPEN"]),
  modelUsed: z.string().min(1),
  degradedReason: z.string().optional(),
  configWarnings: z.array(z.string()),
  redactionCount: z.number().int().nonnegative(),
  summary: z.string().min(3).max(255),
  projectKey: z.string().regex(/^[A-Z][A-Z0-9_]{1,9}$/).nullable(),
  projectKeyError: z.string().optional(),
  issueType: z.enum(["Task", "Bug", "Story"]),
  labels: z.array(z.string().min(1)).min(1).max(10),
  riskFlags: z.array(z.string()),
  descriptionAdf: adfDocumentSchema,
});

export type HarvestOutput = z.infer<typeof harvestOutputSchema>;

export function normalizeJiraSummary(candidate: string, fallbackTitle = "Captured Issue"): string {
  const trimmed = candidate.replace(/\u0000/g, "").trim();
  const base = trimmed.length > 0 ? trimmed : fallbackTitle.trim() || "Captured Issue";
  const padded = base.length < 3 ? `Issue: ${base}` : base;
  return padded.slice(0, 255);
}

export function createEmergencyFallbackOutput(
  reason: string,
  safeSummary = "Captured Engineering Context"
): HarvestOutput {
  return {
    mode: "degraded",
    partialDegradation: false,
    circuitState: "CLOSED",
    modelUsed: "emergency-internal-fallback",
    degradedReason: reason,
    configWarnings: [],
    redactionCount: 0,
    summary: normalizeJiraSummary(`[DEGRADED] ${safeSummary}`),
    projectKey: null,
    projectKeyError: "Verify target Jira projectKey before issue creation.",
    issueType: "Task",
    labels: ["conharvester", "degraded-mode"],
    riskFlags: [reason],
    descriptionAdf: {
      version: 1,
      type: "doc",
      content: [
        {
          type: "paragraph",
          content: [{ type: "text", text: `[DEGRADED MODE — ${reason}]` }],
        },
      ],
    },
  };
}

function nonEmptyLine(value: string, fallback = "Unspecified context item."): string {
  const trimmed = value.replace(/\u0000/g, "").trim();
  return trimmed.length > 0 ? trimmed : fallback;
}

export function buildAdfDocument(params: {
  overview: string;
  acceptanceCriteria: string[];
  riskNotes: string[];
  sourceUrl?: string;
  modeBanner?: string;
}): AdfDocument {
  const content: AdfDocument["content"] = [];

  if (params.modeBanner && params.modeBanner.trim().length > 0) {
    content.push({
      type: "paragraph",
      content: [{ type: "text", text: nonEmptyLine(params.modeBanner), marks: [{ type: "strong" }] }],
    });
  }

  content.push(
    {
      type: "heading",
      attrs: { level: 2 },
      content: [{ type: "text", text: "Technical Context & Summary" }],
    },
    {
      type: "paragraph",
      content: [{ type: "text", text: nonEmptyLine(params.overview, "Captured engineering context.") }],
    }
  );

  const cleanCriteria = params.acceptanceCriteria
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
    .slice(0, 8);

  const effectiveCriteria =
    cleanCriteria.length > 0
      ? cleanCriteria
      : ["Verify implementation behavior against captured engineering context."];

  content.push(
    {
      type: "heading",
      attrs: { level: 3 },
      content: [{ type: "text", text: "Acceptance Criteria" }],
    },
    {
      type: "bulletList",
      content: effectiveCriteria.map((criterion) => ({
        type: "listItem" as const,
        content: [
          {
            type: "paragraph" as const,
            content: [{ type: "text" as const, text: nonEmptyLine(criterion) }],
          },
        ],
      })),
    }
  );

  const cleanRisks = params.riskNotes
    .map((item) => item.trim())
    .filter((item) => item.length > 0)
    .slice(0, 8);

  if (cleanRisks.length > 0) {
    content.push(
      {
        type: "heading",
        attrs: { level: 3 },
        content: [{ type: "text", text: "Adversarial Review & Guardrail Notes" }],
      },
      {
        type: "bulletList",
        content: cleanRisks.map((note) => ({
          type: "listItem" as const,
          content: [
            {
              type: "paragraph" as const,
              content: [{ type: "text" as const, text: nonEmptyLine(note) }],
            },
          ],
        })),
      }
    );
  }

  if (params.sourceUrl && params.sourceUrl.trim().length > 0) {
    content.push({
      type: "paragraph",
      content: [
        {
          type: "text",
          text: `Captured Reference URL: ${params.sourceUrl.trim()}`,
          marks: [{ type: "code" }],
        },
      ],
    });
  }

  return adfDocumentSchema.parse({
    version: 1,
    type: "doc",
    content,
  });
}
