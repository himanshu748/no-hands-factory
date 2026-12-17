# Dark Factory runner

Headless Band SDK runner for the Starfield x BAND Dark Factory entry. It connects four Codex seats — lead, planner, builder and reviewer — to one Band room and points all of them at the same result checkout.

This directory is factory infrastructure, not the service the band builds. The submission repository is separate.

## Layout

- `mandates/` — generic standing instructions for each seat
- `src/agent.ts` — one seat process using `CodexAdapter`
- `src/run-factory.mjs` — supervisor for all four seats
- `src/setup-band.mjs` — Band API helper for registering seats, creating the room and sending the initial dispatch

`agent_config.yaml` and `band-runtime.json` are local credential/runtime files and are ignored.
