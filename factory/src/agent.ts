import { Agent, CodexAdapter, loadAgentConfig } from "@band-ai/sdk";
import fs from "node:fs";
import path from "node:path";

const role = process.argv[2];
if (!role) {
  console.error("usage: npm run agent -- <role-key>");
  process.exit(2);
}

const factoryRoot = process.env.FACTORY_ROOT ?? process.cwd();
const resultRepo = process.env.RESULT_REPO;
const mandatesDir = process.env.MANDATES_DIR ?? path.join(factoryRoot, "mandates");
const configPath = process.env.BAND_AGENT_CONFIG ?? path.join(factoryRoot, "agent_config.yaml");
if (!resultRepo || !path.isAbsolute(resultRepo)) {
  console.error("RESULT_REPO must be the absolute path of the shared result repository");
  process.exit(2);
}
const mandatePath = path.join(mandatesDir, `${role}.md`);
if (!fs.existsSync(mandatePath)) {
  console.error(`missing mandate: ${mandatePath}`);
  process.exit(2);
}
const mandate = fs.readFileSync(mandatePath, "utf8");
const childEnv = Object.fromEntries(
  Object.entries(process.env).filter((entry): entry is [string, string] => typeof entry[1] === "string"),
);

const adapter = new CodexAdapter({
  config: {
    model: process.env.CODEX_FACTORY_MODEL ?? "gpt-5.3-codex",
    reasoningEffort: "high",
    reasoningSummary: "concise",
    sandboxMode: "danger-full-access",
    approvalPolicy: "never",
    networkAccessEnabled: true,
    webSearchMode: "disabled",
    enableExecutionReporting: true,
    emitThoughtEvents: true,
    turnTimeoutMs: 3_600_000,
    workspaceForRoom: () => resultRepo,
    codexEnv: childEnv,
    customSection: `${mandate}\n\nOperational context: the shared checkout is ${resultRepo}. Work only in that checkout unless a task explicitly names readable inputs outside it. Your mandate above is your complete standing instruction; follow it exactly.`,
    debug: process.env.BAND_DEBUG === "1",
  },
});

const agent = Agent.create({
  adapter,
  config: loadAgentConfig(role, configPath),
});

console.log(`starting ${role} with mandate ${mandatePath}`);
await agent.run();
