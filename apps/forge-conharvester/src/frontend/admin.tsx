import React, { useState } from "react";
import ForgeReconciler, { Button, Heading, SectionMessage, Stack, Text } from "@forge/react";
import { invoke } from "@forge/bridge";

const AdminApp = () => {
  const [secret, setSecret] = useState<string | null>(null);
  const [health, setHealth] = useState<string | null>(null);

  const loadSecret = async (action?: string) => {
    const res = (await invoke("adminAction", { action })) as Record<string, unknown>;
    if (res.pairingSecret) setSecret(String(res.pairingSecret));
    if (res.availableModels) {
      setHealth(`Models: ${(res.availableModels as string[]).join(", ")} | Breaker: ${String(res.circuitState)}`);
    }
  };

  return (
    <Stack space="space.200">
      <Heading as="h3">ConHarvester — Admin Pairing &amp; Model Health</Heading>
      <Button appearance="primary" onClick={() => loadSecret()}>Reveal Install Pairing Secret</Button>
      <Button appearance="warning" onClick={() => loadSecret("rotate")}>Rotate Pairing Secret</Button>
      <Button onClick={() => loadSecret("health")}>Check Groq Model Health</Button>
      {secret ? (
        <SectionMessage appearance="information">
          <Text>{`Pairing Secret: ${secret}`}</Text>
        </SectionMessage>
      ) : null}
      {health ? (
        <SectionMessage appearance="information">
          <Text>{health}</Text>
        </SectionMessage>
      ) : null}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <AdminApp />
  </React.StrictMode>
);
