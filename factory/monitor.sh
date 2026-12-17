#!/bin/bash
set -u
FACTORY_ROOT=${FACTORY_ROOT:-$(cd "$(dirname "$0")" && pwd)}
WORKSPACE_ROOT=${WORKSPACE_ROOT:-/home/ubuntu}
RESULT_REPO=${RESULT_REPO:-$WORKSPACE_ROOT/band-work/result}
MONITOR_LOG=${MONITOR_LOG:-$WORKSPACE_ROOT/band-work/factory-monitor.log}
ROOM_WATCH=${ROOM_WATCH:-/tmp/room-watch.json}
BAND_KEY_FILE=${BAND_KEY_FILE:-$WORKSPACE_ROOT/.band-user-key}
cd "$FACTORY_ROOT" || exit 1
while true; do
  ts=$(date -Is)
  if BAND_USER_KEY="$(cat "$BAND_KEY_FILE")" node src/export-room.mjs "$ROOM_WATCH" >/dev/null 2>/tmp/room-watch.err; then
    ROOM_WATCH="$ROOM_WATCH" python3 - <<'PY' >> "$MONITOR_LOG"
import json,datetime,os
try:
 x=json.load(open(os.environ['ROOM_WATCH']))
 msgs=x['messages']
 texts=[m for m in msgs if m.get('messageType')=='text']
 last=msgs[-1] if msgs else {}
 print(datetime.datetime.now().isoformat(), 'messages',len(msgs),'texts',len(texts),'last',last.get('insertedAt'),last.get('senderName'),(last.get('content') or '')[:100].replace('\n',' '), flush=True)
except Exception as e: print(datetime.datetime.now().isoformat(),'parse-error',e,flush=True)
PY
  else
    echo "$ts export-error $(head -c 120 /tmp/room-watch.err)" >> "$MONITOR_LOG"
  fi
  (cd "$RESULT_REPO" && echo "$(date -Is) git $(git log --oneline -1 2>/dev/null) dirs $(find . -maxdepth 1 -type d -name 'stage-*' | sort | tr '\n' ' ')" >> "$MONITOR_LOG") 2>/dev/null
  sleep "${MONITOR_INTERVAL:-60}"
done
