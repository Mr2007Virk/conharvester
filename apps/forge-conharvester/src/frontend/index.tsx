import React, { useState } from "react";
import ForgeReconciler, {
  Badge,
  Button,
  Label,
  SectionMessage,
  Stack,
  Text,
  TextArea,
  Textfield,
} from "@forge/react";
import { invoke } from "@forge/bridge";

const SAMPLE_INCIDENT = `Incident: Auth token leak in stack trace
Authorization: Bearer ${"gsk" + "_9A8b"}7C6d5E4f3G2h1J0kLmNoPqRsTuVw
DB_PASSWORD=MySuperSecretProdPass99!
Contact: dev.lead@chitkara.edu.in | +91 98765 43210
at AuthController.verify (/app/src/auth_v2/controllers/index.ts:44:9)`;

function readVal(e: unknown): string {
  if (typeof e === "string") return e;
  return (e as { target?: { value?: string } })?.target?.value ?? "";
}

const App = () => {
  const [projectKey, setProjectKey] = useState("SCRUM");
  const [title, setTitle] = useState("Investigate Auth Service Incident");
  const [rawText, setRawText] = useState(SAMPLE_INCIDENT);
  const [status, setStatus] = useState<Record<string, unknown> | null>(null);
  const [busy, setBusy] = useState(false);

  const runHarvest = async (commitIssue: boolean) => {
    setBusy(true);
    try {
      const res = (await invoke("harvest", {
        projectKey,
        title,
        rawText,
        issueType: "Bug",
        commitIssue,
      })) as Record<string, unknown>;
      setStatus(res);
    } finally {
      setBusy(false);
    }
  };

  const result = (status?.result ?? null) as Record<string, unknown> | null;
  const createdIssue = (status?.issue ?? null) as { key?: string; errors?: unknown; errorMessages?: string[] } | null;

  return (
    <Stack space="space.200">
      <Label labelFor="ch-proj-key">Target Jira Project Key (Required)</Label>
      <Textfield id="ch-proj-key" value={projectKey} onChange={(e: unknown) => setProjectKey(readVal(e))} />
      <Label labelFor="ch-title">Issue Title</Label>
      <Textfield id="ch-title" value={title} onChange={(e: unknown) => setTitle(readVal(e))} />
      <Label labelFor="ch-raw">Raw Engineering Notes / Stack Trace</Label>
      <TextArea id="ch-raw" value={rawText} onChange={(e: unknown) => setRawText(readVal(e))} />
      <Stack space="space.100">
        <Button appearance="primary" isDisabled={busy} onClick={() => runHarvest(false)}>
          {busy ? "Running..." : "Scrub & Synthesize ADF Preview"}
        </Button>
        <Button appearance="warning" isDisabled={busy} onClick={() => runHarvest(true)}>
          {busy ? "Creating Issue..." : "Create Verified Jira Issue"}
        </Button>
      </Stack>
      {status?.error ? (
        <SectionMessage appearance="error">
          <Text>{String(status.error)}</Text>
        </SectionMessage>
      ) : null}
      {createdIssue?.key ? (
        <SectionMessage appearance="success">
          <Text>{`✅ Created Verified Jira Issue: ${createdIssue.key} — open /browse/${createdIssue.key} to view full ADF spec!`}</Text>
        </SectionMessage>
      ) : null}
      {status && status.ok === false && !status.error && createdIssue ? (
        <SectionMessage appearance="error">
          <Text>{`Jira API rejected issue creation: ${JSON.stringify(createdIssue)}`}</Text>
        </SectionMessage>
      ) : null}
      {result ? (
        <SectionMessage appearance={result.mode === "live" ? "information" : "warning"}>
          <Stack space="space.100">
            <Badge appearance={result.mode === "live" ? "added" : "removed"}>
              {`Mode: ${String(result.mode)} | Circuit: ${String(result.circuitState)}`}
            </Badge>
            <Text>{`Redactions: ${String(result.redactionCount)} | Model: ${String(result.modelUsed)}`}</Text>
            <Text>{`Summary: ${String(result.summary)}`}</Text>
          </Stack>
        </SectionMessage>
      ) : null}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <App />
  </React.StrictMode>
);
