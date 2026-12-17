import fs from "node:fs";
import path from "node:path";

const API = process.env.BAND_API_BASE ?? "https://app.band.ai/api/v1";
const userKey = process.env.BAND_USER_KEY;
if (!userKey) {
  console.error("BAND_USER_KEY is required");
  process.exit(2);
}
const factoryRoot = process.env.FACTORY_ROOT ?? process.cwd();
const workspaceRoot = process.env.WORKSPACE_ROOT ?? "/home/ubuntu";
const kickoffRepo = process.env.KICKOFF_REPO ?? `${workspaceRoot}/repos/dark-factory-org`;
const resultRepo = process.env.RESULT_REPO ?? `${workspaceRoot}/band-work/result`;
const checksRoot = process.env.CHECKS_ROOT ?? `${workspaceRoot}/band-work/checks`;
const roomTitle = process.env.BAND_ROOM_TITLE ?? "Exposure Dark Factory";
const runtimePath = path.join(factoryRoot, "band-runtime.json");
const configPath = path.join(factoryRoot, "agent_config.yaml");

const seats = [
  ["factory-lead", "Factory Lead", "Coordinates autonomous software factory seats, assigns complete work items, integrates accepted results, and reports outcomes."],
  ["factory-planner", "Factory Planner", "Analyzes requirements and produces implementation plans, risk lists, and acceptance checklists for the factory."],
  ["factory-builder", "Factory Builder", "Implements scoped software work items in the shared checkout, verifies them, fixes review findings, and commits evidence."],
  ["factory-reviewer", "Factory Reviewer", "Independently inspects and verifies completed software work against requirements without editing production code."],
];

async function api(method, endpoint, body) {
  const res = await fetch(`${API}${endpoint}`, {
    method,
    headers: { "content-type": "application/json", "x-api-key": userKey },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data;
  try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
  if (!res.ok) {
    throw new Error(`${method} ${endpoint} -> ${res.status}: ${text.slice(0, 1000)}`);
  }
  return data;
}

function dispatch() {
  return `You are the lead seat for our factory. Build all four stages, coordinating the other seats and keeping every stage in its own complete, buildable folder.

Workspace root: ${workspaceRoot}
Working folder: ${kickoffRepo}
Track: exposure
Result repository: ${resultRepo}

Build each stage from its own spec, starting from the previous stage's code. Do not open a later stage's spec until the stage before it is complete, and do not change a stage folder once the next spec is open. Keep every seat busy within the current stage.

Specs: ${kickoffRepo}/challenges/exposure/spec/stage-1.md to stage-4.md
Folder layout in the result repository: stage-1/, stage-2/, stage-3/, stage-4/.
Read each spec only when its stage starts and build what it asks. Keep earlier stages unchanged. Each service needs its own Dockerfile, RUN.md and source.

Every delegated handoff must contain the complete task and the complete current stage spec text, not only a path. The implementer must post the full committed revision. The reviewer must independently run checks against a handoff that also contains the complete requirements. Save wall-clock time: run independent work in parallel where safe, such as review preparation while checks run. Avoid repeating work another seat has already verified. Run one harness check at a time, since parallel checks overload the machine and time out.

Treat minimising the quarter's loss as a central product requirement, not an optional extra. Design and implement the strongest practical planning policy the specs allow: use the full state and future consequences available to the service, prefer verifiable risk reduction over simple heuristics, and never settle for the document's starting policy when a better policy is feasible.

To check a stage, run commands like:
cd ${kickoffRepo} && . .venv/bin/activate && python -m harness run --track exposure --repo ${resultRepo} --stage 1 --out ${checksRoot}/s1-01
Use a fresh --out directory every run. Before moving on, use --mode isolated for the final check of that stage. The desired result is 'claimed stage: N' for stage-N/. Do not treat shipped checks as the whole specification; reread the spec for untested requirements.

From this dispatch until your final report, the human provides no further input. Do not ask the human anything. If the band cannot proceed, record the blocker and available evidence as the stage outcome. Commit the band's work in the result repository as it progresses on the integration branch, without amending, rebasing, squashing, or leaving implementation commits on a detached HEAD.`;
}

let runtime = fs.existsSync(runtimePath) ? JSON.parse(fs.readFileSync(runtimePath, "utf8")) : {};
if (!runtime.agents) runtime.agents = {};

for (const [key, name, description] of seats) {
  if (runtime.agents[key]?.id && runtime.agents[key]?.api_key) {
    console.log(`${key}: already registered`);
    continue;
  }
  const created = await api("POST", "/me/agents/register", { agent: { name, description } });
  const agent = created.data.agent;
  const apiKey = created.data.credentials.api_key;
  runtime.agents[key] = { id: agent.id, name: agent.name, api_key: apiKey };
  console.log(`${key}: registered ${agent.id}`);
}

const yaml = Object.entries(runtime.agents).map(([key, a]) => `${key}:\n  agent_id: "${a.id}"\n  api_key: "${a.api_key}"\n`).join("");
fs.writeFileSync(configPath, yaml, { mode: 0o600 });

if (!runtime.room?.id) {
  const participants = Object.values(runtime.agents).map((a) => ({ participant_id: a.id, role: "member" }));
  const lead = runtime.agents["factory-lead"];
  const created = await api("POST", "/me/chats", {
    chat: {
      title: roomTitle,
      participants,
      message: { content: dispatch(), mentions: [{ id: lead.id, name: lead.name }] },
    },
  });
  const room = created.data.chat ?? created.data.room ?? created.data;
  runtime.room = { id: room.id, title: roomTitle, created_at: new Date().toISOString(), dispatched: true };
  console.log(`room created and dispatch sent: ${room.id}`);
} else {
  console.log(`room already exists: ${runtime.room.id}; not resending dispatch`);
}

fs.writeFileSync(runtimePath, JSON.stringify(runtime, null, 2), { mode: 0o600 });
console.log(`wrote ${configPath} and ${runtimePath}`);
