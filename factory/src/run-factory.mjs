import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";

const factoryRoot = process.env.FACTORY_ROOT ?? process.cwd();
const resultRepo = process.env.RESULT_REPO;
if (!resultRepo) {
  console.error("RESULT_REPO is required");
  process.exit(2);
}
if (!process.env.CODEX_API_KEY) {
  console.error("CODEX_API_KEY is required");
  process.exit(2);
}
const roles = ["factory-lead", "factory-planner", "factory-builder", "factory-reviewer"];
const logsDir = path.join(factoryRoot, "logs");
fs.mkdirSync(logsDir, { recursive: true });
const children = new Map();

function start(role) {
  const log = fs.createWriteStream(path.join(logsDir, `${role}.log`), { flags: "a" });
  const child = spawn("npx", ["tsx", "src/agent.ts", role], {
    cwd: factoryRoot,
    env: { ...process.env, RESULT_REPO: resultRepo, FACTORY_ROOT: factoryRoot },
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.pipe(log);
  child.stderr.pipe(log);
  child.on("exit", (code, signal) => {
    log.write(`\n[supervisor] exited code=${code} signal=${signal}; restarting in 5s\n`);
    children.delete(role);
    if (!stopping) setTimeout(() => start(role), 5000);
  });
  children.set(role, child);
  console.log(`started ${role} pid=${child.pid}`);
}

let stopping = false;
for (const role of roles) start(role);
for (const signal of ["SIGINT", "SIGTERM"]) {
  process.on(signal, () => {
    stopping = true;
    for (const child of children.values()) child.kill("SIGTERM");
    setTimeout(() => process.exit(0), 1000);
  });
}
