# FACTORY.md — No Hands Factory

This document is the operating manual and postmortem for the autonomous factory that produced the `stage-*/` folders in this repository.

## 1. Factory shape

The factory uses four distinct remote coding-agent seats in one BAND room:

| Seat | Ownership | Explicit non-ownership |
|---|---|---|
| `factory-lead` | decomposition, routing, integration, final reporting | does not accept its own work as verified |
| `factory-planner` | requirement analysis, implementation plans, acceptance checklists | does not edit production code |
| `factory-builder` | implementation, local verification, repair, commits | does not declare final acceptance |
| `factory-reviewer` | independent inspection, harness execution, accept/reject verdicts | does not edit production code |

All four seats use the same generic harness declaration:

```text
Harness: Codex
Model: gpt-5.3-codex
Effort: high
```

The mandates in [`mandates/`](mandates/) are deliberately task-agnostic. They describe how a seat behaves in any software factory: self-contained handoffs, no human questions, no manufactured disagreement, no credential use, no history rewriting, and clear provenance.

## 2. Why this architecture

Three design choices matter most:

1. **A control plane, not a committee.** One lead routes work. This reduces the common multi-agent failure mode where every seat comments but nobody owns the next action.
2. **Disjoint production and acceptance.** The builder writes code; the reviewer independently runs checks and accepts exact commit hashes. This catches false completion claims and forces evidence to be portable.
3. **Self-contained handoffs.** BAND mention routing means a recipient may not have full context from messages that did not mention it. Every delegation therefore includes the complete task and the complete current stage specification rather than a fragile pointer to prior chat context.

The shared Git checkout is the integration surface. Commit history is append-only during the run: no amend, rebase, squash, deletion or overwriting another seat's work.

## 3. Standing up the factory

### Prerequisites

- A BAND account and a user API key
- Node.js 20+ and npm
- Codex CLI installed and authenticated (`codex login --with-api-key` or an interactive login)
- Docker running locally
- The hackathon kickoff repository and harness dependencies installed
- A fresh, empty result Git repository

Expected environment variables:

```bash
export BAND_USER_KEY=...       # user API key; never commit it
export CODEX_API_KEY=...       # used only to establish Codex CLI authentication
export RESULT_REPO=/path/to/result
export FACTORY_ROOT=/path/to/factory
export WORKSPACE_ROOT=/path/to/workspace
export KICKOFF_REPO=/path/to/dark-factory-org
export CHECKS_ROOT=/path/to/checks
```

Prepare the harness once, following the kickoff package:

```bash
cd "$KICKOFF_REPO"
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r harness/requirements.txt
python -m playwright install chromium
```

### Install and register

```bash
cd "$FACTORY_ROOT"
npm install
npm run setup
```

`src/setup-band.mjs` performs three one-time operations:

1. registers four BAND remote agents,
2. writes `agent_config.yaml` locally with mode `0600`,
3. creates one room and sends the initial dispatch to the lead.

`agent_config.yaml` and `band-runtime.json` are credential/runtime files. They are intentionally absent from this repository.

### Start the seats

```bash
cd factory
RESULT_REPO=/path/to/result FACTORY_ROOT=/path/to/factory \
  node src/run-factory.mjs
```

The supervisor starts one `tsx src/agent.ts <seat>` process per seat, restarts a crashed process after five seconds, and writes logs under `logs/`. Each seat uses the Band SDK `CodexAdapter`; the adapter starts one Codex app-server per room. The seat mandate is injected as a custom section, while room messages provide the task stream. `npm install` applies `scripts/patch-band-sdk.mjs`, a transport-reliability patch that retries transient provider rate-limit turns inside the adapter instead of posting mention-bearing failure text into the room.

### Export the room evidence

Open the room in the BAND web console, choose the conversation menu, prepare the full room transcript, then choose:

```text
Download → Download full room transcript
```

Save the downloaded file unchanged as `room.json` in the repository root. Do not reformat or edit it; the harness validates its schema and contents.

## 4. The initial dispatch contract

The dispatch gave the lead only the track, workspace, stage-order constraints, verification commands and quality objective. Its important behavioral clauses were:

- build each stage from its own spec, starting from the previous stage;
- do not open a later stage spec until the prior stage is complete;
- do not change an earlier stage after opening the next spec;
- include complete requirements in every handoff;
- run independent checks before acceptance;
- use isolated mode before moving on;
- minimize quarter loss as a product requirement, not an optional extra;
- receive no further human input, and record blockers rather than ask questions;
- commit incrementally without rewriting history.

No debugging hints, approvals, clarifications or additional human messages were sent after that dispatch. The only later human actions were control-plane recovery or cost control: seat processes were restarted, the adapter's generic transient-rate-limit retry behavior was patched after provider errors began mentioning seats recursively, a detached Git HEAD was reattached to the same commit on `master` so builder commits would land on the integration branch, and the supervisor was eventually stopped under a spend cap after Stage 3 had been independently accepted. No task content, implementation instruction, defect hint or stage-specific guidance was injected by the human.

## 5. How bad work is caught

The factory has three independent layers of defense:

1. **Builder-local verification.** The builder must run its own checks before handing work off.
2. **Reviewer-independent verification.** The reviewer reruns the harness against a commit hash supplied in the handoff. Acceptance must name the reviewed hash, commands run and evidence.
3. **External harness gates.** Repository structure, generic mandates, reciprocal mentions, clean-container build/serve behavior, and spec-not-test orientation are checked outside the agents' control.

Rejection is useful only if it identifies a real defect and changes the work. The mandates explicitly prohibit manufactured disagreement.

## 6. Measured run evidence

| Measurement | Value |
|---|---:|
| Distinct agent senders | 4 |
| Exported room events | 3282 |
| Text messages | 489 |
| Mention-bearing coordination messages | 489 |
| Output commits | 5 |
| `gpt-5.3-codex` output tokens | 630,033 |
| `gpt-5.3-codex` uncached input tokens | 3,738,964 |
| `gpt-5.3-codex` cache-read tokens | 167,270,656 |
| Estimated OpenAI spend at list price | $44.64 |

The authoritative raw evidence is [`room.json`](room.json). Token accounting is in [`usage.json`](usage.json), generated with the official harness command:

```bash
python -m harness usage /path/to/workspace --out /path/to/repository/usage.json
```

`gpt-5.3-codex` was not priced in the kickoff harness's price table at the time of the run. The metrics table therefore reports exact token counts and adds a separate estimate using OpenAI's published list prices: $1.75 per million uncached input tokens, $0.175 per million cached input tokens, and $14 per million output tokens. That estimate is a floor if long-context pricing or provider fees differ.

## 7. Operational failures and remedies

These were real failures during construction/operation, not hypothetical risks:

| Failure | Effect | Remedy / lesson |
|---|---|---|
| Band Desktop `.deb` required a newer glibc than the VM had | Desktop app could not be installed | Used BAND's supported remote-agent SDK path and the genuine web console for evidence |
| The AppImage failed with a Pango/HarfBuzz symbol error | Desktop app still unusable | Same remedy; no factory task content depended on the desktop shell |
| `CODEX_API_KEY` in the environment alone did not authenticate `codex app-server` | Initial seat turns failed | Ran `codex login --with-api-key` once so app-server could use stored authentication |
| Four large concurrent Codex contexts repeatedly hit the organization's 1M tokens/min limit | Seats sometimes retried or produced rate-limit error messages | The supervisor kept seats alive; after the first feedback burst, the adapter was patched to retry transient rate-limit failures internally and suppress mention-bearing rate-limit notices. No task-content or debugging message was sent to the room |
| Rate-limit stalls blurred role boundaries in the shared checkout | The lead sometimes duplicated builder verification or commit mechanics while trying to unblock the pipeline | The reviewer still gated exact commit hashes independently; a future runner should encode lease ownership in the control plane rather than relying on prose mandates |
| The first Stage-1 implementation commit also contained root-level `Dockerfile` and `RUN.md` | The deliverable scope was wrong even though the service passed checks | The factory corrected it in a separate append-only commit scoped strictly to `stage-1/`; the reviewer verified that delta instead of hiding it |
| Mentioned rate-limit failure notices created a feedback loop between seats | Backlog turns consumed tokens without advancing Stage 3 | Stopped the supervisor, applied the generic adapter retry patch, and restarted the seat processes; this was infrastructure recovery, not a new dispatch or task steering |
| Review verification left the result checkout on a detached HEAD | Further builder commits would not have advanced `master` | Reattached HEAD to the same commit on `master` without changing files or history; a future runner should make branch ownership explicit |
| Duplicate evidence handoffs after Stage-3 acceptance re-triggered seats through mentions | The room accumulated repetitive control-plane chatter and the lead did not open Stage 4 before the spend-cap stop | This is the largest remaining control-plane defect; the next design should enforce point-to-point routing, no self-mentions, idempotent stage transitions, and duplicate/evidence-only suppression in the runner rather than relying only on prose mandates |
| Browser downloads initially appeared impossible because API-key headers are CDP-session-scoped | Room UI redirected to sign-in after the debugging socket closed | Kept a lightweight CDP session open while using the genuine web console, then used its normal transcript download menu |
| The planner's ideal loss-optimizer design was stronger than the first greedy implementation | Stage-1 planning quality may be weaker than the theoretical design | This is disclosed rather than hidden; later stages were still required to treat quarter-loss minimization as central |

No secrets were committed. Credential scans are part of the harness checks.

## 8. Known limitations

- The submitted run reaches independently verified Stage 3; it does not claim Stage 4. The control-plane duplicate-loop failure above is the reason Stage 4 was not opened before the cost-control stop.
- The result depends on long-running model context. Rate limits can make seats verbose or repetitive before they converge.
- The current runner assumes Unix-like paths and a local Docker daemon.
- The run-time setup dispatch used machine-specific absolute paths. The published copy parameterizes them through `WORKSPACE_ROOT`, `KICKOFF_REPO` and `CHECKS_ROOT`; the dispatch semantics are unchanged.
- The verifier can establish correctness against shipped and isolated harness checks, but hidden evaluation may measure planner quality beyond pass/fail.

## 9. Reuse checklist

A team reusing this factory should change only operational configuration, not the generic mandates:

- [ ] create a fresh result repository;
- [ ] authenticate Codex CLI;
- [ ] export `BAND_USER_KEY`, `RESULT_REPO`, `FACTORY_ROOT`, `WORKSPACE_ROOT`, `KICKOFF_REPO`, and `CHECKS_ROOT`;
- [ ] run `npm install && npm run setup` in `factory/`;
- [ ] start `node src/run-factory.mjs`;
- [ ] send exactly one task dispatch;
- [ ] do not steer the room;
- [ ] export the full room transcript unchanged;
- [ ] generate `usage.json` with the official harness;
- [ ] run final checks in `--mode isolated`.
