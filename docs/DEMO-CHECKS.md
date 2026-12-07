# Pre-flight checks and the CLI walkthrough

What to run before presenting, what each command must print, and how to show the
whole tool from a terminal. Every figure below is what the bundled fixtures
actually produce; if a number differs, that is the signal to stop and look.

Paths are given relative to the repository, or as environment variables you set
for your own machine.

```powershell
cd <repo>
$PY = "python"          # or the full path to your interpreter
```

---

## 0. The two commands that check everything

```powershell
python -m pytest -q
python web\verify.py
```

`pytest` is the detector suite. `verify.py` drives the web UI with Playwright,
re-captures the two images `README.md` embeds, and exits non-zero if any check
fails, naming the one that did.

| where you run it | expected |
|---|---|
| a host **without** `spatch` (Windows) | `112 passed, 22 skipped` -- the 22 are the Coccinelle-only tests |
| a host **with** `spatch` (Linux, the Docker image, WSL) | `123 passed, 1 skipped, 10 xfailed` |
| `web/verify.py` | `PASS -- README images in ...\docs\screenshots`, exit 0 |

The 10 `xfailed` are the documented `cve_id`-not-set-for-spatch-candidates gap,
not new failures. Running the suite only where `spatch` is absent leaves the
Coccinelle path untested, so do it on a host that has it before a release.

---

## 1. Pre-flight: the numbers

### Bundled fixtures, built-in matcher

```powershell
python main.py scan tests/sample_kernel --llm heuristic --kernel-version 6.12
```

Expected: **23 candidates, 12 likely race, 11 likely safe**, every candidate's
engine `builtin`.

### Bundled fixtures, shipped rules

```powershell
python main.py scan tests/sample_kernel --llm heuristic --kernel-version 6.12 --external-tools
```

Expected **where only Semgrep is present**: **7 candidates**, engine `semgrep`,
and the warning `spatch (Coccinelle) not found on PATH; skipping.`

Expected **where both are present**: more, and a mix of `coccinelle` and
`semgrep`. On `tests/ground_truth` with both, 20 candidates (17 Coccinelle,
3 Semgrep); with neither, that tree reads **0**, because its fixtures only match
the Coccinelle rules.

The count dropping when you pass `--external-tools` is correct. The built-in
matcher and the rule set are different detectors, not two views of one.

### Ground truth

```powershell
python main.py validate
```

Must surface the reported shared-IV race and exonerate the snapshotted fix.

---

## 2. A real kernel tree

```powershell
$env:RACEMAP_DEMO_TREE = "D:\src\linux\net\tls"     # your own checkout
python main.py scan $env:RACEMAP_DEMO_TREE --llm heuristic --kernel-version 6.12
```

Scope to a subsystem; a whole tree is minutes, a subsystem is seconds.
`--subsystem` narrows it further.

**A real upstream subsystem will often read 0, and that is an answer rather than
a failure.** Prove the instrument still works by running the same command
against `tests/sample_kernel/net/tls`, which must read 2. A zero whose positive
control was never run says nothing.

With `--external-tools` on a host that has `spatch`, a real subsystem does
produce candidates: `net/tls` of a 6.12.y tree reads 7, all Coccinelle; its
`crypto/` reads 34 across both engines. These are **candidates**, not findings:
the triage layer is what separates them, and `toctou_double_fetch` in particular
is a wide net.

---

## 3. Which engine runs where

| | built-in matcher | Semgrep rules | Coccinelle (20 rules) |
|---|---|---|---|
| Windows | yes | yes, `pip install semgrep` | **no** -- `spatch` has no Windows build |
| Linux / WSL | yes | yes | yes, `apt install coccinelle` |
| the Docker image | yes | yes | yes, installed in the image |

The web UI reads this from the server (`RM_BOOT.tools`) and labels the **Rule
engines** switch with what is actually reachable, so it cannot offer a run the
host cannot perform. Whatever is skipped comes back with the scan in
`engines.warnings`.

A candidate's `engine` field is the engine that produced it: `builtin`,
`coccinelle` or `semgrep`. Nothing reports an engine that did not run.

---

## 4. Ollama and the other triage engines

```powershell
# start a server (any one of the models you have pulled)
ollama serve

# point racemap at a model that exists on this machine.
# qwen2.5-coder:7b is the one measured against the ground-truth pair: it calls
# the snapshotted variant likely_safe, which the plain qwen2.5:7b does not.
$env:RACEMAP_OLLAMA_MODEL = "qwen2.5-coder:7b"
python main.py scan tests/sample_kernel/crypto --llm ollama --kernel-version 6.12 --verbose
```

Expected: the engine reported as `ollama:<model>`, real per-candidate reasoning,
and a confidence that varies -- the offline heuristic reports a fixed 0.7 for
every `likely_race`, so a different number is the signal that the model ran.

**Use a subdirectory.** A 7B model on CPU takes roughly 20 seconds per
candidate, so `tests/sample_kernel/crypto` (2 candidates) is about 40 seconds
while the whole tree is minutes. On a GPU the same model answers in a few
seconds per candidate, so the subdirectory advice matters mainly on CPU.

Three failure paths, all of which report the reason rather than silently
degrading:

| situation | what the run says |
|---|---|
| no server | `no Ollama server reachable at ...; start one with 'ollama serve'`, and the scan finishes in about a second |
| server up, model not pulled | `model '<name>' is not pulled; available: ...` |
| cloud engine, no key | `ANTHROPIC_API_KEY not set` / `OPENAI_API_KEY not set` / `GEMINI_API_KEY not set` |

In every case the scan still completes on the heuristic, and each candidate's
`model` field records the fallback, e.g. `ollama (fallback: heuristic)`. The web
UI shows the same thing as `requested` / `effective` / the reason.

`--llm auto` tries ollama, anthropic, openai, gemini, then the heuristic.

---

## 5. Showing the whole thing from a terminal

The scripted walkthrough pauses between steps:

```powershell
.\demo.ps1                 # interactive
.\demo.ps1 -NoPause        # straight through, for recording
```

```bash
./demo.sh                  # the same walkthrough on Linux/macOS
```

Set `RACEMAP_DEMO_TREE` first if you want the real-kernel step; without it that
step prints how to enable itself and is skipped.

The steps it runs, which are also the manual version:

1. **`python main.py validate`** -- ground truth: surface the reported race,
   exonerate the fix. This is the claim the tool is built on, so it goes first.
2. **`python main.py scan tests/sample_kernel/ --llm heuristic --json racemap_report.json`**
   -- 23 candidates, 12 likely races, ranked JSON on disk.
3. **`--external-tools`** -- the same scan through the shipped Coccinelle and
   Semgrep rules, with the host's actual engine availability printed first.
4. **`--llm ollama`** on a subdirectory, then **`--llm auto`** -- the triage
   layer is swappable and an unreachable engine is reported, not hidden.
5. **a real kernel subsystem** -- the same command, a real tree.

Then the UI, if you want it:

```powershell
python web\server.py       # http://127.0.0.1:5005
```

Other exports worth showing from the CLI:

```powershell
python main.py scan tests/sample_kernel --output sarif      # results/scan.sarif
python main.py diff --old <tree-a> --new <tree-b>           # new / resolved / persistent
```

---

## 6. Things that look like failures and are not

| what you see | why |
|---|---|
| `tests/ground_truth` reads 0 | those fixtures only match the Coccinelle rules; no `spatch` on this host |
| a real subsystem reads 0 | the shape is not there; re-run the fixture as a positive control |
| the count drops with `--external-tools` | a different detector, not a regression |
| the **Rule engines** switch says only Semgrep is available | correct on Windows; the UI is reporting, not failing |
| an Ollama scan is slow | a 7B model on CPU, about 20 s per candidate |
| `pytest` skips 22 tests | no `spatch`; run the suite on a host that has it before a release |

One operational note: `web/server.py` runs with the reloader off, so **restart it
after changing code** or you will be testing the copy already in memory.
