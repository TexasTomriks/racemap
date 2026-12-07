#!/usr/bin/env bash
#
# racemap presenter walkthrough (Linux/macOS).
# Black Hat Arsenal Europe 2026.
#
# Usage:  ./demo.sh            # interactive, pauses between steps
#         ./demo.sh --no-pause # run straight through (for recording)
set -euo pipefail

cd "$(dirname "$0")"
PY="${PYTHON:-python3}"
PAUSE=1
[[ "${1:-}" == "--no-pause" ]] && PAUSE=0

c_reset=$'\e[0m'; c_bold=$'\e[1m'; c_cyan=$'\e[36m'; c_green=$'\e[32m'; c_dim=$'\e[2m'

hr()      { printf '%s\n' "${c_dim}────────────────────────────────────────────────────────────${c_reset}"; }
section() { echo; hr; printf '%s\n' "${c_bold}${c_cyan}▶ $1${c_reset}"; hr; }
note()    { printf '%s\n' "${c_dim}$1${c_reset}"; }
pause()   { [[ $PAUSE -eq 1 ]] && { echo; read -r -p "${c_green}[ Enter to continue ]${c_reset} " _ || true; } || true; }

clear || true
printf '%s\n' "${c_bold}racemap${c_reset} -- Linux kernel shared page-cache race scanner with LLM triage"
note "Static analysis (Coccinelle + Semgrep) → LLM triage → ranked report."
note "The LLM judges locking sufficiency only. It never generates exploits."
pause

section "STEP 1 -- Validate against ground truth (algif_skcipher)"
note "Must surface the reported shared-IV race and exonerate the snapshotted fix."
$PY main.py validate
pause

section "STEP 2 -- Scan a sample kernel tree (offline heuristic triage)"
note "Default subsystems (net/, crypto/, drivers/char/, io_uring/, fs/, mystery/)"
note "-- expect 12 likely races across 23 candidates, 0% measured false-positive rate."
$PY main.py scan tests/sample_kernel/ --llm heuristic --kernel-version 6.8.0-124 \
    --json racemap_report.json
note "Ranked JSON written to racemap_report.json"
pause

section "STEP 3 -- Run the shipped Coccinelle / Semgrep rules"
note "By default racemap uses its own pattern matcher. --external-tools runs the"
note "20 Coccinelle rules and the Semgrep rules instead. Coccinelle needs spatch,"
note "which has no Windows build, so racemap reports what it could actually reach"
note "rather than quietly doing less."
note "  on this host: spatch=$(command -v spatch >/dev/null 2>&1 && echo yes || echo no)  semgrep=$(command -v semgrep >/dev/null 2>&1 && echo yes || echo no)"
echo
note "\$ racemap scan tests/sample_kernel/ --external-tools"
$PY main.py scan tests/sample_kernel/ --llm heuristic --kernel-version 6.8.0-124 --external-tools
pause

section "STEP 4 -- Swap the triage backend with --llm"
note "Same pipeline, swappable LLM. heuristic is fully offline and deterministic;"
note "ollama is local and private; anthropic / openai / gemini are cloud options."
note "An engine that is unreachable does not fail the scan: it falls back to the"
note "heuristic and the run says so, naming the reason."
echo
# A small target on purpose: a 7B model on CPU takes roughly 20 seconds per candidate, so
# the full tree would stall the walkthrough for minutes.
note "\$ racemap scan tests/sample_kernel/crypto --llm ollama   # local, private"
$PY main.py scan tests/sample_kernel/crypto --llm ollama --kernel-version 6.8.0-124 --json racemap_ollama.json
if [ -f racemap_ollama.json ]; then
  # Narrate what actually happened instead of asserting it in advance: the same script runs
  # on a laptop with Ollama and on one without.
  note "  engine actually used: $($PY -c "import json,sys; d=json.load(open('racemap_ollama.json')); print(', '.join(sorted({c.get('model','?') for c in d.get('results',[])})) or 'no candidates')" 2>/dev/null)"
fi
echo
# Same small target: AUTO_CHAIN tries ollama first, so on a host where Ollama is running the
# full tree would otherwise spend ~20 seconds per candidate.
note "\$ racemap scan tests/sample_kernel/crypto --llm auto   # ollama, anthropic, openai, gemini, heuristic"
$PY main.py scan tests/sample_kernel/crypto --llm auto --kernel-version 6.8.0-124 --quiet
pause

section "STEP 5 -- A real kernel tree"
note "Everything above is the bundled fixture set. The same command takes a real"
note "tree; scope it to a subsystem so the walkthrough stays short."
# Supplied by the presenter, not hardcoded: the path differs per machine and a literal one
# would carry a username into a public repository.
#   export RACEMAP_DEMO_TREE=/usr/src/linux/net/tls
if [ -n "${RACEMAP_DEMO_TREE:-}" ] && [ -d "$RACEMAP_DEMO_TREE" ]; then
  note "\$ racemap scan $RACEMAP_DEMO_TREE"
  $PY main.py scan "$RACEMAP_DEMO_TREE" --llm heuristic --kernel-version 6.12
  note "  A real upstream subsystem that does not carry the fixture's shape reads 0."
  note "  That is the answer, not a failure: the positive control is the fixture above."
else
  note "  Set RACEMAP_DEMO_TREE to a kernel subsystem to include this step, e.g."
  note "    export RACEMAP_DEMO_TREE=/usr/src/linux/net/tls"
fi
pause

section "DONE"
note "Ranked JSON: racemap_report.json   |   Run the test suite with: pytest -q"
note "Web UI: python web/server.py   ->   http://127.0.0.1:5005"
