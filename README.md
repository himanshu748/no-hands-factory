# No Hands Factory

A four-seat autonomous software factory for the Starfield Labs × BAND Dark Factory Hackathon.

One human dispatch goes into a BAND room. Four remote coding-agent seats — lead, planner, builder and reviewer — decompose the Exposure specification, implement the service in a shared Git checkout, independently verify it, and produce the stage folders in this repository. After dispatch, the human does not steer, approve, debug or answer questions.

## Result at a glance

| Stage | Folder | Harness evidence |
|---|---:|---|
| Stage 1 | ✅ | stage-1-report.json |
| Stage 2 | ✅ | stage-2-report.json |
| Stage 3 | ✅ | stage-3-report.json |
| Stage 4 | — | not yet passed |

**Stage 4 is not claimed.** The submitted run stopped after independently accepted Stage 3 under a cost cap; `FACTORY.md` documents the duplicate-control-loop failure and what the next runner must enforce.

- Factory seats: **4 distinct remote agents** (`factory-lead`, `factory-planner`, `factory-builder`, `factory-reviewer`)
- Harness/model: **Codex / gpt-5.3-codex / high effort**
- Room evidence: `3282` exported events, `489` text messages, `489` mention-bearing coordination messages
- Output history: `5` commits; no amend, rebase or squash after the run started
- Final verification target: clean Docker build in the harness's isolated mode

## Rubric fit

| Criterion | Evidence in this repository |
|---|---|
| Factory (25%) | Four distinct seats, generic mandates, self-contained handoffs, reproducible runner source in `factory/` |
| Exposure score (30%) | Cumulative `stage-*/` folders and isolated harness reports in `evidence/` |
| Agent teamwork (25%) | Mention-routed delegation, independent reviewer acceptance/rejection, repair loop and unchanged room export |
| App (20%) | Stateful Exposure API, durable restart semantics, dashboard surface and risk-aware patch-planning objective |

## Evidence index

| Artifact | Why it matters |
|---|---|
| [`room.json`](room.json) | Unmodified full BAND room export; the complete audit trail |
| [`usage.json`](usage.json) | Harness-generated model usage for sessions that touched the result workspace |
| [`FACTORY.md`](FACTORY.md) | Enough detail for another team to stand up and operate the same factory |
| [`mandates/`](mandates/) | Generic standing instructions for every seat |
| [`factory/`](factory/) | Scrubbed factory runner source; credentials and runtime files are excluded |
| [`evidence/`](evidence/) | Harness reports and key verification artifacts copied without alteration |
| [`presentation/no-hands-factory.pdf`](presentation/no-hands-factory.pdf) | Submission presentation |

Video: https://youtu.be/tpaIIvGt_-M

## Repository layout

```text
README.md
FACTORY.md
mandates/
room.json
usage.json
stage-1/
stage-2/
stage-3/
stage-4/       # absent in this run; not claimed
factory/
evidence/
presentation/
```

Stage folders are cumulative: each stage starts from the previous stage's implementation and adds that stage's specification. Earlier stage folders are not backfilled with later code.

## Verify it locally

Install the hackathon harness from the kickoff repository, then run:

```bash
python -m harness check /path/to/no-hands-factory --track exposure
python -m harness run --track exposure \
  --repo /path/to/no-hands-factory \
  --stage 3 \
  --mode isolated \
  --out /tmp/no-hands-factory-check
```

The isolated harness builds and runs the service without outbound network access. Stage folders are self-contained Docker deliverables.

## The factory in one paragraph

The lead owns decomposition and integration. The planner converts requirements into implementation and acceptance plans. The builder writes production code and commits it. The reviewer cannot edit production code; it independently runs the harness and accepts or rejects exact commit hashes. Every handoff is required to be self-contained because mention routing means recipients cannot assume access to messages that did not mention them. This separation of production and acceptance is the core teamwork mechanism.

## Provenance note

`README.md`, `FACTORY.md`, packaging scripts and presentation material were prepared outside the autonomous production loop, as allowed by the participant guide. The service implementations under `stage-*/` were written by the factory seats during the room run. `room.json` is the evidence of that process.
