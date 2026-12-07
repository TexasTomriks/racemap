<#
  racemap presenter walkthrough (Windows PowerShell).
  Black Hat Arsenal Europe 2026.

  Usage:  .\demo.ps1            # interactive, pauses between steps
          .\demo.ps1 -NoPause   # run straight through (for recording)
#>
param([switch]$NoPause)

$ErrorActionPreference = "Stop"
Set-Location -Path $PSScriptRoot
$PY = if ($env:PYTHON) { $env:PYTHON } else { "python" }

function Section($t) {
    Write-Host ""
    Write-Host ("-" * 60) -ForegroundColor DarkGray
    Write-Host "> $t" -ForegroundColor Cyan
    Write-Host ("-" * 60) -ForegroundColor DarkGray
}
function Note($t) { Write-Host $t -ForegroundColor DarkGray }
function Pause-Demo {
    if (-not $NoPause) {
        Write-Host ""
        Read-Host "[ Enter to continue ]" | Out-Null
    }
}

Clear-Host
Write-Host "racemap" -ForegroundColor White -NoNewline
Write-Host " - Linux kernel shared page-cache race scanner with LLM triage"
Note "Static analysis (Coccinelle + Semgrep) -> LLM triage -> ranked report."
Note "The LLM judges locking sufficiency only. It never generates exploits."
Pause-Demo

Section "STEP 1 - Validate against ground truth (algif_skcipher)"
Note "Must surface the reported shared-IV race and exonerate the snapshotted fix."
& $PY main.py validate
Pause-Demo

Section "STEP 2 - Scan a sample kernel tree (offline heuristic triage)"
Note "Default subsystems (net/, crypto/, drivers/char/, io_uring/, fs/, mystery/)"
Note "- expect 12 likely races across 23 candidates, 0% measured false-positive rate."
& $PY main.py scan tests/sample_kernel/ --llm heuristic --kernel-version 6.8.0-124 --json racemap_report.json
Note "Ranked JSON written to racemap_report.json"
Pause-Demo

Section "STEP 3 - Run the shipped Coccinelle / Semgrep rules"
Note "By default racemap uses its own pattern matcher. --external-tools runs the"
Note "20 Coccinelle rules and the Semgrep rules instead. Coccinelle needs spatch,"
Note "which has no Windows build, so racemap reports what it could actually reach"
Note "rather than quietly doing less."
$spatch  = [bool](Get-Command spatch  -ErrorAction SilentlyContinue)
$semgrep = [bool](Get-Command semgrep -ErrorAction SilentlyContinue)
Note ("  on this host: spatch={0}  semgrep={1}" -f $spatch, $semgrep)
Write-Host ""
Note '$ racemap scan tests/sample_kernel/ --external-tools'
& $PY main.py scan tests/sample_kernel/ --llm heuristic --kernel-version 6.8.0-124 --external-tools
Pause-Demo

Section "STEP 4 - Swap the triage backend with --llm"
Note "Same pipeline, swappable LLM. heuristic is fully offline and deterministic;"
Note "ollama is local and private; anthropic / openai / gemini are cloud options."
Note "An engine that is unreachable does not fail the scan: it falls back to the"
Note "heuristic and the run says so, naming the reason."
Write-Host ""
# A small target on purpose: a 7B model on CPU takes roughly 20 seconds per
# candidate, so the full tree would stall the walkthrough for minutes.
Note '$ racemap scan tests/sample_kernel/crypto --llm ollama   # local, private'
& $PY main.py scan tests/sample_kernel/crypto --llm ollama --kernel-version 6.8.0-124 --json racemap_ollama.json
if (Test-Path racemap_ollama.json) {
    # Narrate what actually happened instead of asserting it in advance: the same
    # script runs on a laptop with Ollama and on one without.
    $models = (Get-Content racemap_ollama.json -Raw | ConvertFrom-Json).results.model | Select-Object -Unique
    Note ("  engine actually used: {0}" -f ($models -join ", "))
}
Write-Host ""
# Same small target: AUTO_CHAIN tries ollama first, so on a host where Ollama is
# running this would otherwise spend ~20 seconds per candidate on the full tree.
Note '$ racemap scan tests/sample_kernel/crypto --llm auto   # ollama->anthropic->openai->gemini->heuristic'
& $PY main.py scan tests/sample_kernel/crypto --llm auto --kernel-version 6.8.0-124 --quiet
Pause-Demo

Section "STEP 5 - A real kernel tree"
Note "Everything above is the bundled fixture set. The same command takes a real"
Note "tree; scope it to a subsystem so the walkthrough stays short."
# Supplied by the presenter, not hardcoded: the path differs per machine and a
# literal one would carry a username into a public repository.
#   $env:RACEMAP_DEMO_TREE = "D:\src\linux\net\tls"
$real = $env:RACEMAP_DEMO_TREE
if ($real -and (Test-Path $real)) {
    Note ("$ racemap scan {0}" -f $real)
    & $PY main.py scan $real --llm heuristic --kernel-version 6.12
    Note "  A real upstream subsystem that does not carry the fixture's shape reads 0."
    Note "  That is the answer, not a failure: the positive control is the fixture above."
} else {
    Note "  Set RACEMAP_DEMO_TREE to a kernel subsystem to include this step, e.g."
    Note '    $env:RACEMAP_DEMO_TREE = "D:\src\linux\net\tls"'
}
Pause-Demo

Section "DONE"
Note "Ranked JSON: racemap_report.json   |   Run the test suite with: pytest -q"
Note "Web UI: python web/server.py   ->   http://127.0.0.1:5005"
