import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const targets = [
  path.join(root, "node_modules/@band-ai/sdk/dist/chunk-5O6OK4ZT.js"),
  path.join(root, "node_modules/@band-ai/sdk/dist/index.cjs"),
];

const onMessageAnchor = `  async onStarted(agentName, agentDescription) {
    await super.onStarted(agentName, agentDescription);
    this.ensureSystemPrompt();
  }
  async onMessage(message, tools, history, participantsMessage, contactsMessage, context) {
    this.debug("codex_adapter.on_message.start", {
`;

const onMessageReplacement = `  async onStarted(agentName, agentDescription) {
    await super.onStarted(agentName, agentDescription);
    this.ensureSystemPrompt();
  }
  async onMessage(message, tools, history, participantsMessage, contactsMessage, context) {
    const maxRateLimitRetries = Number(this.baseConfig.rateLimitMaxRetries ?? 80);
    for (let attempt = 0; ; attempt += 1) {
      try {
        await this.onMessageOnce(message, tools, history, participantsMessage, contactsMessage, context);
        return;
      } catch (error) {
        const text = error?.message ?? String(error);
        const rateLimited = /rate limit exceeded|tokens per min|rate_limit/i.test(text);
        if (!rateLimited || attempt >= maxRateLimitRetries) throw error;
        const delayMs = Math.min(20000, 5000 + attempt * 1000) + Math.floor(Math.random() * 1000);
        this.logger.warn("codex_adapter.rate_limit_retry", { roomId: context.roomId, attempt: attempt + 1, delayMs });
        await new Promise((resolve) => setTimeout(resolve, delayMs));
      }
    }
  }
  async onMessageOnce(message, tools, history, participantsMessage, contactsMessage, context) {
    this.debug("codex_adapter.on_message.start", {
`;

const failureAnchor = `    const failureReport = reportedFailureInLoop ? Promise.resolve() : safeSendFailure(tools, failure, this.logger, { roomId });
    await Promise.all([failureReport, deliverNotice(tools, replyText, mention)]);
    throw new ProviderTurnFailedError(failure);
`;

const failureReplacement = `    const failureReport = reportedFailureInLoop ? Promise.resolve() : safeSendFailure(tools, failure, this.logger, { roomId });
    const rateLimited = /rate limit exceeded|tokens per min|rate_limit/i.test(failure?.message ?? replyText);
    const notice = rateLimited ? Promise.resolve() : deliverNotice(tools, replyText, mention);
    await Promise.all([failureReport, notice]);
    throw new ProviderTurnFailedError(failure);
`;


const chatterAnchor = `        } else {
          output = await tools.executeToolCall(toolName, arguments_);
        }
`;

const chatterReplacement = `        } else {
          const content = typeof arguments_?.content === "string" ? arguments_.content : "";
          const rateLimitChatter = toolName === "band_send_message" && content.length < 1600 && /rate[- ]limit|TPM/i.test(content) && /acknowledg|noted|logged|received|standby|paused|idle|no actionable|transient/i.test(content);
          if (rateLimitChatter) {
            tools.turn.recordTool("band_no_reply");
            output = { status: "ok", suppressed: "rate_limit_chatter" };
          } else {
            output = await tools.executeToolCall(toolName, arguments_);
          }
        }
`;

for (const file of targets) {
  if (!fs.existsSync(file)) continue;
  let source = fs.readFileSync(file, "utf8");
  if (!source.includes("codex_adapter.rate_limit_retry")) {
    if (!source.includes(onMessageAnchor)) throw new Error(`missing Codex onMessage patch anchor in ${file}`);
    source = source.replace(onMessageAnchor, onMessageReplacement);
  }
  if (!source.includes("const notice = rateLimited")) {
    if (!source.includes(failureAnchor)) throw new Error(`missing failure patch anchor in ${file}`);
    source = source.replace(failureAnchor, failureReplacement);
  }
  if (!source.includes("rateLimitChatter")) {
    if (!source.includes(chatterAnchor)) throw new Error(`missing chatter patch anchor in ${file}`);
    source = source.replace(chatterAnchor, chatterReplacement);
  }
  fs.writeFileSync(file, source);
  console.log(`patched ${path.relative(root, file)}`);
}
