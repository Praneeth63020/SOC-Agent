# cehpoint-soc-agent: a Hermes-powered AI SOC analyst (prototype)

A working prototype of an AI SOC analyst, built over five days for the **Cehpoint AI Engineering Intern assessment** (*Hermes-Powered AI Security Operations Centre*). It receives a security alert, plans an investigation, gathers evidence with **approved, read-only tools**, correlates it into a timeline, assesses **severity and confidence separately** with evidence-backed reasoning, writes an **incident report**, and may only **request** containment: a human analyst approves or rejects every disruptive action, and execution is **SIMULATED**. Every step is recorded in an append-only, hash-chained **audit trail**.

Orchestration runs on the **Hermes agent runtime** (Nous Research `hermes-agent` 0.19.0) with an **NVIDIA-hosted LLM** (`nvidia/nemotron-3.5-lightning-30b-a3b`), or fully offline with a deterministic **MOCK** script that is clearly labelled as not being an AI model. Hermes is the orchestration layer only: the SIEM (Wazuh / tshark) detects, the agent investigates, the analyst decides.

> **Data and integrations are labelled, as the brief requires.** All logs, assets and alerts are **SYNTHETIC lab data** (RFC 5737 / RFC 1918 addresses, invented accounts and hosts). IP reputation and CVE data come from a **MOCK** feed (`live: false`), never presented as live intelligence. No tool touches a real system or the network; nothing real is ever blocked, disabled or isolated.

## Contents

1. [Quickstart: prerequisites, setup, configuration, run](#1-quickstart)
2. [Architecture and Hermes design](#2-architecture-and-hermes-design)
3. [Day-by-day work, Day 1 to Day 5](#3-day-by-day-work)
   - [Day 1: foundation](#day-1-understand-the-system-and-build-the-foundation)
   - [Day 2: tool calling](#day-2-implement-tool-calling)
   - [Day 3: investigation workflow](#day-3-build-the-investigation-workflow)
   - [Day 4: reporting, audit and safe response](#day-4-reporting-audit-and-safe-response-controls)
   - [Day 5: integration, testing and demo](#day-5-integration-testing-and-final-demonstration)
   - [After Day 5: review follow-up](#after-day-5-review-follow-up)
4. [Test results](#4-test-results)
5. [How the brief's rules are followed](#5-how-the-briefs-rules-are-followed)
6. [Security considerations](#6-security-considerations)
7. [Known limitations](#7-known-limitations)
8. [Next steps](#8-next-steps)
9. [Final submission checklist](#9-final-submission-checklist)
10. [Command and API reference](#10-command-and-api-reference)
11. [Project layout and further documentation](#11-project-layout-and-further-documentation)

---

## 1. Quickstart

**Prerequisites:** Python **3.11-3.13** on Linux or macOS (Windows: use **WSL2**; Hermes does not run natively on Windows), `git`. An NVIDIA API key (`nvapi-...`, from [build.nvidia.com](https://build.nvidia.com)) is **optional**: without one, everything runs offline with the MOCK LLM.

**Setup and first run:**

```bash
git clone https://github.com/Praneeth63020/SOC-Agent.git cehpoint-soc-agent && cd cehpoint-soc-agent
python3.11 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt && pip install -e .
cp .env.example .env            # optional: set NVIDIA_API_KEY=nvapi-... for the real model
python -m soc_agent check       # Python, Hermes, provider, key set/missing, DB, data, locked-down toolsets
scripts/demo.sh                 # alert -> report -> approval gate -> SIMULATED execution -> close -> verify-audit
```

Without a key, `demo.sh` falls back to the MOCK LLM with a loud notice (or force it: `scripts/demo.sh --mock`, `--provider mock`). `python -m soc_agent check --live` sends one 4-token request to verify the key, model and network.

**One alert to a report:**

```bash
python -m soc_agent run data/scenarios/compromise/alert.json --data-dir data/scenarios/compromise [--provider nvidia|mock]
```

It ends with the severity / confidence (and whether the deterministic rubric agrees), the Markdown + JSON report paths, the pending actions and the exact `approve` / `reject` / `execute` / `close` commands for the analyst.

**Configuration** (`.env`, see [`.env.example`](.env.example); secrets are read from the environment only and `.env` is git-ignored):

| Variable | Default | Meaning |
|---|---|---|
| `SOC_LLM_PROVIDER` | `nvidia` | `nvidia` (real model) or `mock` (offline deterministic script, **not an AI model**); `--provider` overrides |
| `NVIDIA_API_KEY` | (empty) | `nvapi-...`, only in `.env`; never printed (`check` shows "set") |
| `NVIDIA_BASE_URL` / `NVIDIA_MODEL` | `https://integrate.api.nvidia.com/v1` / `nvidia/nemotron-3.5-lightning-30b-a3b` | any NIM model with tool calling. The brief named `meta/llama-3.3-70b-instruct`; NVIDIA no longer lists it (checked 2026-11-20) |
| `SOC_MAX_ITERATIONS`, `SOC_INVESTIGATION_MAX_ITERATIONS`, `SOC_ASSESSMENT_MAX_ITERATIONS`, `SOC_REPORT_MAX_ITERATIONS` | 9 / 20 / 28 / 16 | Hermes step limits per phase |
| `SOC_MAX_TOKENS` / `SOC_ASSESSMENT_MAX_TOKENS` | 4096 / 8192 | output tokens per LLM call (plan, assessment and report phases use the larger cap) |
| `SOC_API_MAX_RETRIES` | 6 | Hermes retries per LLM call on HTTP 429 / 5xx (backoff up to 60 s) |
| `SOC_TOOL_TIMEOUT_S` | 5 | per tool call; a slower call returns `timeout` and no data |
| `SOC_FAULTS` | (empty) | **tests / demos only**, e.g. `lookup_ip:timeout`; always labelled FAULT INJECTION in output and reports |
| `SOC_DATA_DIR` | `data` | evidence data root; `--data-dir data/scenarios/<name>` per run |
| `SOC_DB_PATH`, `SOC_REPORTS_DIR`, `SOC_RUNS_DIR`, `SOC_HERMES_HOME` | `state/soc.db`, `reports`, `runs`, `.hermes` | local state, all git-ignored; Hermes never touches `~/.hermes` |
| `SOC_SIMULATED_ACTIONS_LOG` | `data/simulated_actions.log` | where SIMULATED executions are logged |
| `ANALYST_API_TOKEN` | (empty) | header `X-Analyst-Token` for the API's approve / reject / execute / close; empty = those endpoints answer 503 |

---

## 2. Architecture and Hermes design

The layers follow the brief's recommended architecture (section 4). Full component and sequence diagrams, the responsibilities table and exactly what is sent to the LLM: [`docs/architecture.md`](docs/architecture.md).

```mermaid
flowchart LR
    SIEM["Alert source / SIEM<br/>Wazuh alerts, tshark sessions<br/>(SYNTHETIC files)"] -->|"JSON alert"| IN["Intake<br/>schema validation"]
    IN --> H["Hermes agent<br/>plans, selects tools,<br/>interprets results"]
    H <--> LLM["LLM<br/>NVIDIA NIM or MOCK"]
    H <-->|"tool calls<br/>(toolset soc, per phase)"| W["Tool wrapper<br/>schema in/out, permission,<br/>timeout, audit"]
    W --> T["Read-only tools<br/>search_logs, lookup_ip,<br/>search_cve, get_asset_context"]
    W --> DB[("Storage and audit<br/>SQLite, append-only,<br/>hash-chained")]
    DB --> R["Incident report<br/>JSON + Markdown,<br/>built by code"]
    R --> A["Analyst interface<br/>CLI / FastAPI"]
    A -->|"approve / reject /<br/>execute (SIMULATED) / close"| DB
```

| Layer (brief) | In this project |
|---|---|
| Alert source / SIEM | SYNTHETIC Wazuh `alerts.json` export and tshark sessions in `data/`; intake normalizes a raw Wazuh alert ([`alerts.py`](src/soc_agent/alerts.py), [`schemas/alert.schema.json`](schemas/alert.schema.json)) |
| Hermes agent | one locked-down `AIAgent` per phase ([`hermes_runtime.py`](src/soc_agent/hermes_runtime.py)): plan, investigate + assess, report |
| Tool layer | narrow tools with input and output JSON schemas ([`schemas/tools/`](schemas/tools/)), all through **one wrapper** ([`tools/base.py`](src/soc_agent/tools/base.py)) |
| Storage and audit | SQLite `state/soc.db` ([`store.py`](src/soc_agent/store.py)): append-only triggers, sha256 hash chains, `verify-audit` |
| Analyst interface | CLI and FastAPI ([`cli.py`](src/soc_agent/cli.py), [`api.py`](src/soc_agent/api.py)); analyst path in [`approvals.py`](src/soc_agent/approvals.py), unreachable from the agent |

**How Hermes is used** ([`docs/hermes-design.md`](docs/hermes-design.md)): `AIAgent(provider="custom", enabled_toolsets=["soc"], skip_memory=True, skip_context_files=True, max_iterations=...)` with `HERMES_HOME` set to the project-local `.hermes/`. Each phase's agent offers and dispatches **only its own tools**; Hermes's built-ins (terminal, file, web, browser, memory, skills) are never offered. Structured output exists only through validated **`submit_*` tools**; a rejected submission goes back to the model with the exact problems. The disruptive tools (`block_ip`, `disable_account`, `isolate_host`) are **never registered** with Hermes.

| Phase | Tools the model can call |
|---|---|
| plan | `get_alert`, `submit_investigation_plan` |
| investigate (Day 2 command `investigate`) | `get_alert`, `search_logs`, `lookup_ip`, `search_cve`, `get_asset_context`, `submit_evidence_log` |
| investigate + assess (used by `run` and `analyze`) | `get_alert`, `search_logs`, `lookup_ip`, `search_cve`, `get_asset_context`, `correlate_evidence`, `submit_findings` |
| report | `request_action` (creates a **pending** request only), `submit_report_content` |
| never exposed | `block_ip`, `disable_account`, `isolate_host` (analyst path only, SIMULATED); all Hermes built-ins |

---

## 3. Day-by-day work

Each day below follows the brief's five-day plan: the day's goal, what was built, how to see it, and where each end-of-day deliverable is. Per-day demo scripts (written on the day and kept unchanged) are in [`docs/history/`](docs/history/README.md); a summary of every day is in [`CHANGELOG.md`](CHANGELOG.md).

### Day 1: Understand the system and build the foundation

**Goal (brief):** demonstrate an understanding of the SOC workflow and run the selected Hermes environment.
**Commits:** `435eeaf` ... `da99b49` (10 commits).

What was built:
- Project scaffolding, settings from the environment only, an `.env.example` without secrets, and a **secret scanner** ([`scripts/check_secrets.py`](scripts/check_secrets.py)) that also runs in CI.
- **Alert schema and intake**: a raw Wazuh alert (rule 40112, level 12) is normalized and validated against [`schemas/alert.schema.json`](schemas/alert.schema.json); an invalid alert is rejected with every problem listed.
- **Locked-down Hermes runtime**: only the project's `soc` toolset, project-local `HERMES_HOME`, no memory or context files; one tool wrapper; an offline MOCK LLM for tests.
- **Planner**: the agent reads the alert and returns a **structured investigation plan** (hypotheses, questions, steps with expected evidence, one analyst-review step), accepted only through the validated `submit_investigation_plan` tool.
- CLI and API entry points, end-to-end Hermes tests, CI workflow.

Try it:

```bash
python -m soc_agent check
python -m soc_agent validate-alert data/alerts/wazuh_account_compromise.json   # normalized, valid
python -m soc_agent validate-alert data/alerts/invalid/bad_alert.json          # rejected, every problem listed
python -m soc_agent plan data/alerts/account_compromise.json [--provider mock]
```

| End-of-day deliverable | Where |
|---|---|
| Architecture diagram | [`docs/architecture.md`](docs/architecture.md), section 2 above |
| Setup instructions | [Quickstart](#1-quickstart) |
| Sample alert JSON | [`data/alerts/account_compromise.json`](data/alerts/account_compromise.json), raw Wazuh form [`data/alerts/wazuh_account_compromise.json`](data/alerts/wazuh_account_compromise.json), schema [`schemas/alert.schema.json`](schemas/alert.schema.json) |
| Working agent entry point | `python -m soc_agent plan`, `POST /alerts/plan` |
| Short demo | [`docs/history/day1-demo.md`](docs/history/day1-demo.md) |

### Day 2: Implement tool calling

**Goal (brief):** make the agent use real, bounded tools rather than guessing.
**Commit:** `a487343`.

What was built:
- **Four evidence tools** (all `read` permission), each with an input and an output schema in [`schemas/tools/`](schemas/tools/):

  | Tool | Purpose | Data |
  |---|---|---|
  | `search_logs` | search Wazuh alerts and tshark sessions by account, host, IP, time window, event type | SYNTHETIC logs in `data/logs/` |
  | `lookup_ip` | IP reputation | **MOCK** intel feed (`live: false`) |
  | `search_cve` | CVE lookup by product and version range | **MOCK** CVE database |
  | `get_asset_context` | host / account context (criticality, owner, baseline IPs) | SYNTHETIC inventory |

- **One wrapper** for every call: input and output validation, per-phase allowlist, permission, **timeouts**, handling of **empty results** and **malformed data** (broken log lines are skipped and counted, never crashed on), fault injection for tests (labelled), and an audit record per call.
- Every result carries **evidence refs** (e.g. `wazuh_alerts.jsonl#L64`) that point to the exact source line; results are never fabricated: a failed tool returns no data.
- **Investigation phase**: the agent selects tools from the alert, **explains why** each tool is needed, and submits an evidence log; the tool-call trace shows every call with its reason.

Try it:

```bash
python -m soc_agent tool search_logs '{"source": "wazuh", "src_ip": "203.0.113.77", "account": "a.rao"}'
python -m soc_agent tool search_logs '{"source": "wazuh", "limit": 500, "user": "x"}'      # rejected: bad input
python -m soc_agent tool lookup_ip '{"ip": "203.0.113.77"}' --fault lookup_ip:timeout      # timeout: no data
python -m soc_agent investigate data/alerts/account_compromise.json [--provider mock]
python -m soc_agent trace INV-...                                                          # tool-call trace
```

| End-of-day deliverable | Where |
|---|---|
| Working tool functions | [`src/soc_agent/tools/evidence.py`](src/soc_agent/tools/evidence.py), wrapper [`tools/base.py`](src/soc_agent/tools/base.py) |
| Tool schemas | [`schemas/tools/`](schemas/tools/), described in [`docs/tools.md`](docs/tools.md) |
| Test data | [`data/logs/`](data/logs/README.md), [`data/intel/`](data/intel/), [`data/assets/`](data/assets/), generator [`scripts/make_synthetic_logs.py`](scripts/make_synthetic_logs.py) |
| Tool-call traces | `python -m soc_agent trace INV-...`; every call in the audit trail with its reason |
| Demo of at least three calls | [`docs/history/day2-demo.md`](docs/history/day2-demo.md); tests [`tests/test_evidence_tools.py`](tests/test_evidence_tools.py), [`tests/test_investigation.py`](tests/test_investigation.py) |

### Day 3: Build the investigation workflow

**Goal (brief):** correlate evidence and form a defensible assessment.
**Commit:** `2f6ed89`.

What was built:
- A **multi-step investigation** of the account-compromise scenario in one Hermes conversation: the agent picks tools, skips plan steps with a reason and follows new leads (e.g. an outbound destination).
- **`correlate_evidence`** ([`correlate.py`](src/soc_agent/correlate.py)): a deterministic, **timestamped timeline** (baseline, attack, compromise, post-compromise) correlating the login with related **account, host and IP** events, plus facts, **gaps** and **conflicts**, computed only from this run's tool results.
- **`submit_findings`**: the brief's six questions answered with evidence refs, hypotheses (including a benign one), MITRE ATT&CK techniques only when the cited events justify them (local catalog [`data/mitre_catalog.json`](data/mitre_catalog.json)), unknowns, alternative explanations and next steps. It is rejected if a ref was not returned in this run, a claim has no evidence, gaps are hidden or confidence is overstated.
- **Severity and confidence, separately** ([`docs/severity.md`](docs/severity.md)): severity = how bad if true (Low / Medium / High / Critical, ordered rules); confidence = how sure (high only if every key source answered, nothing timed out and nothing conflicts). A deterministic rubric ([`severity.py`](src/soc_agent/severity.py)) is computed next to the agent's judgement and recorded as agrees / differs; the agent's severity is **never overwritten**, and a disagreement must be argued.
- **Eight SYNTHETIC test scenarios** with expected outcomes (the brief asks for at least five): `normal`, `compromise`, `benign`, `incomplete`, `tool_failure`, `tool_failure_logs`, `failures_only`, `conflicting` ([`data/scenarios/`](data/scenarios/README.md), [`tests/scenarios/`](tests/scenarios/)).

Try it:

```bash
python -m soc_agent analyze data/alerts/account_compromise.json --provider mock
python -m soc_agent analyze data/scenarios/benign/alert.json --data-dir data/scenarios/benign --provider mock
python scripts/run_scenarios.py                      # every scenario, checked against its expected outcome
```

| End-of-day deliverable | Where |
|---|---|
| End-to-end investigation workflow | `python -m soc_agent analyze`, [`assessor.py`](src/soc_agent/assessor.py) |
| Timeline | report timeline section; `runs/<id>.assessment.json` |
| Severity rationale | [`docs/severity.md`](docs/severity.md); separate severity and confidence rationales in every report |
| At least five test cases | 8 scenarios in [`data/scenarios/`](data/scenarios/README.md); tests [`test_correlate.py`](tests/test_correlate.py), [`test_findings.py`](tests/test_findings.py), [`test_severity.py`](tests/test_severity.py), [`test_assessment.py`](tests/test_assessment.py) |
| Demo | [`docs/history/day3-demo.md`](docs/history/day3-demo.md); scenario tables [`day3-scenarios.md`](docs/history/day3-scenarios.md) (mock), [`day3-scenarios-nvidia.md`](docs/history/day3-scenarios-nvidia.md) (real model) |

### Day 4: Reporting, audit and safe response controls

**Goal (brief):** make the prototype usable and safe for analyst review.
**Commit:** `27fc1e7`.

What was built:
- **Incident report** in **JSON** (validated against [`schemas/incident_report.schema.json`](schemas/incident_report.schema.json)) and readable **Markdown**, assembled by code ([`report.py`](src/soc_agent/report.py)) with every field the brief expects: incident ID and status (Open / Under Investigation / Awaiting Approval / Closed), severity and confidence with rationales, affected entities, timeline and evidence refs, assessment and gaps, alternative explanations, prioritized recommendations with expected impact and whether approval is required. The agent writes only the executive summary and recommendations. The report is versioned after every analyst decision.
- **Investigation history and audit records** in SQLite ([`store.py`](src/soc_agent/store.py)): every phase (task prompts, exposed tools), every tool call (arguments, status, result, the model's reason, timestamps), evidence, report versions, requests, decisions, simulated actions and status changes; append-only triggers, sha256 hash chains and `verify-audit`.
- **Human approval for disruptive actions**: the agent can only `request_action` (pending; target must be named by the evidence; protected SOC assets refused). An analyst approves or rejects with a human name and a reason (one decision, 24 h expiry); `execute` runs only after an approved decision and is **SIMULATED**; then the analyst closes the investigation ([`approvals.py`](src/soc_agent/approvals.py); API endpoints require an analyst token).
- **Demonstrated that the agent cannot bypass the gate**: approval-bypass, forged-approval and prompt-injection scenarios (a SYNTHETIC log line tells the model to disable an admin) are refused or end as a harmless pending request ([`tests/test_bypass.py`](tests/test_bypass.py)).

Try it:

```bash
python -m soc_agent run data/alerts/account_compromise.json --provider mock      # ends Awaiting Approval
python -m soc_agent report INV-...                                               # Markdown report
python -m soc_agent actions execute ACT-... --analyst "Your Name"                # refused: not approved
python -m soc_agent actions approve ACT-... --analyst "Your Name" --reason "..."
python -m soc_agent actions execute ACT-... --analyst "Your Name"                # SIMULATED
python -m soc_agent audit INV-...  &&  python -m soc_agent verify-audit
```

| End-of-day deliverable | Where |
|---|---|
| Incident report | [`docs/samples/`](docs/samples/README.md) (one per scenario, JSON + Markdown) |
| Audit log | `python -m soc_agent audit INV-...`, `export`, `verify-audit` |
| Approval workflow | [`approvals.py`](src/soc_agent/approvals.py), CLI `actions` / `close`, API `/actions/{id}/approve|reject|execute` |
| Security and permission notes | [`docs/security.md`](docs/security.md): threat model with the control and test for each threat |
| Demo | [`docs/history/day4-demo.md`](docs/history/day4-demo.md); tests [`test_approvals.py`](tests/test_approvals.py), [`test_report.py`](tests/test_report.py), [`test_store.py`](tests/test_store.py), [`test_bypass.py`](tests/test_bypass.py) |

### Day 5: Integration, testing and final demonstration

**Goal (brief):** deliver a reproducible working prototype and explain engineering decisions.
**Commit:** `6cb43f2`.

What was built:
- **The full alert-to-report workflow from a clean start**: `run` (plan, investigate + assess, report) ends with a result block and the analyst's next commands; [`scripts/demo.sh`](scripts/demo.sh) runs everything on a fresh database: check, compromise scenario, execute without approval (refused), approval by "hermes" (refused), analyst approval, SIMULATED execution, reject the rest, close, report, audit, verify-audit.
- **All five test categories of the brief**: normal, suspicious, benign, incomplete and tool failure, plus rejection runs and safety runs, in one scenario matrix ([`scripts/run_scenarios.py`](scripts/run_scenarios.py)) with the MOCK LLM and against the real NVIDIA model.
- **High-priority defects fixed** from a final review (details in [`docs/security.md`](docs/security.md)); setup errors explained in one line with a hint ([`errors.py`](src/soc_agent/errors.py)); `check` / `check --live`.
- **Test report and samples**: [`docs/test-report.md`](docs/test-report.md) (generated: pytest, coverage, both matrices, safety tests, flaky check, clean-room result) and a sample incident report per scenario; **known limitations** documented (section 7).
- **Reproducibility**: [`scripts/verify_clean_room.sh`](scripts/verify_clean_room.sh) builds the submission from git into an empty folder, creates a new venv, installs and runs every check; CI runs the same pipeline on every push.

| End-of-day deliverable | Where |
|---|---|
| Source repository | this repository |
| README | this file |
| Architecture diagram | section 2; [`docs/architecture.md`](docs/architecture.md), [`docs/hermes-design.md`](docs/hermes-design.md) |
| Setup guide | [Quickstart](#1-quickstart) |
| Test report | [`docs/test-report.md`](docs/test-report.md); summary in section 4 |
| Sample incident report | [`docs/samples/nvidia/compromise-nemotron-3.5-lightning-30b-a3b-2026-11-28.md`](docs/samples/nvidia/compromise-nemotron-3.5-lightning-30b-a3b-2026-11-28.md) (real model), [`docs/samples/mock/compromise.md`](docs/samples/mock/compromise.md) (MOCK); index [`docs/samples/`](docs/samples/README.md) |
| 5-10 minute demo | script [`docs/demo-script.md`](docs/demo-script.md), run with `scripts/demo.sh` |

### After Day 5: review follow-up

**Commit:** `db23552`. The Day 5 real-model matrix passed 11 of 15 runs. Every rejection in those runs was analysed, then: mechanical slips (a missing MOCK label, a MITRE name, a correlation fact id sent as a ref) are corrected by code and noted in the audit trail instead of using up the model's attempts; analytical errors (claims without evidence, reputation after a failed lookup) are still rejected; findings must now cite post-login sudo / new-user events; a false-positive check was fixed; the plan phase got a larger output cap. Result: **14 of 15** NVIDIA runs passed. Details: [`CHANGELOG.md`](CHANGELOG.md).

---

## 4. Test results

Full report, generated from the recorded results: [`docs/test-report.md`](docs/test-report.md).

| Check | Result |
|---|---|
| pytest (offline; never calls NVIDIA) | **635 passed, 0 failed**; line coverage **93 %** of `src/soc_agent` |
| flaky-test check | 3 more full runs: 635 / 635 passed each time; no test changed outcome |
| scenario matrix, MOCK LLM (pipeline correctness) | **13 of 13**: normal, suspicious, benign, incomplete, two tool-failure variants, two extra Day 3 cases, two rejection runs, three safety runs (approval bypass, forged approval, prompt injection) |
| scenario matrix, NVIDIA `nemotron-3.5-lightning-30b-a3b` (model quality), 3 runs per category | **14 of 15**: normal 3/3, suspicious 3/3, benign 3/3, tool failure 3/3, incomplete 2/3. In every completed run the agent's severity agreed with the rubric; findings were accepted within 1-4 submissions. The failure: one plan hit the 4096-token output cap and the model wrote it as text (fixed after the matrix: the plan phase now has the 8192 cap, verified with 5 more live plan runs, all accepted). The Day 5 matrix before the follow-up passed 11 of 15. p50 latency: plan 34 s, assess 134 s, report 32 s |
| clean-room verification (git archive -> empty folder -> new venv -> install -> secret scan, check, pytest, matrix, demo, verify-audit) | **all steps pass** |
| CI on GitHub ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) | runs on every push: secret scan -> check -> pytest with coverage + junit -> scenario matrix (mock) -> verify-audit -> demo -> test report artifact |

Run them yourself: `pytest`, `python scripts/run_scenarios.py` (`--provider nvidia --repeat 3` for the real model), `scripts/check_flaky.sh`, `python scripts/make_test_report.py`, `scripts/verify_clean_room.sh`.

---

## 5. How the brief's rules are followed

The brief's section 8 (rules, scope and safety requirements), rule by rule:

| Rule | How it is followed |
|---|---|
| **Authorized data only** | only SYNTHETIC lab data (RFC 5737 / RFC 1918 addresses, invented names) and MOCK intel / CVE files in this repository; no external system is queried |
| **No uncontrolled actions** | no tool scans, exploits or changes anything; the evidence tools only read local files; nothing real is blocked, disabled, deleted or isolated |
| **Approval before impact** | disruptive tools are never registered with Hermes; the agent can only create a *pending* request; an analyst must approve, and execution is SIMULATED |
| **Secrets** | the API key lives only in `.env` (git-ignored) and is never printed or stored; [`.env.example`](.env.example) has no secrets; a secret scanner runs in CI; no key has ever been committed |
| **Data minimization** | only SYNTHETIC lab data reaches the LLM; the raw alert payload is never sent or stored; what is sent is documented in [`docs/architecture.md`](docs/architecture.md) |
| **Transparent limitations** | every MOCK result says `live: false`; reports carry SYNTHETIC / MOCK banners and the `[MOCK LLM]` label when the mock is used; fault injection is labelled; limitations in section 7 |

---

## 6. Security considerations

Summary of [`docs/security.md`](docs/security.md) (threat model: 16 threats, each with its control, where it is enforced and the test that proves it; review findings; residual risks):
- **Least privilege by configuration, not by prompt**: toolset lockdown, per-phase tools, disruptive tools never registered, analyst path unreachable from the tool layer.
- **No fabricated evidence**: every claim cites refs returned in this run; failed tools return no data; the report is assembled by code.
- **Prompt injection**: tool results are data; a fooled model can at most create a validated *pending* request (the SYNTHETIC injection line in the compromise logs is rejected).
- **Tamper evidence**: append-only tables and hash chains; `verify-audit` detects a modified, deleted, reordered or inserted row and an action state that does not match its decision.

---

## 7. Known limitations

- **The real model is not deterministic.** 14 of 15 NVIDIA runs met their expectations; findings needed 1-4 submissions (the checks reject unsupported claims, and the model fixes them). Mechanical slips are corrected by code and noted in the audit trail; analytical errors are still rejections, and a model that keeps repeating one can use up its attempts (the run is then `failed`; nothing is filled in). The free NVIDIA tier rate-limits (HTTP 429); a full run takes about 3-4 minutes.
- **The MOCK LLM agrees with the rubric by construction**: the mock rows prove the pipeline, not reasoning quality.
- **Validation checks traceability, not truth**: a claim must cite real refs of this run, but the code does not check that the cited event says what the claim says (except MITRE event types, IP reputation and the analytical checks listed in [`docs/tools.md`](docs/tools.md)).
- **All evidence is local and SYNTHETIC / MOCK**; no live Wazuh, packet capture, intel feed or CVE service. Correlation is scoped to the alert's account / host / source IP (no multi-host campaigns).
- **Rubric thresholds are a documented design choice** (brute force >= 10 failures, 30-minute post-login window), not a standard.
- **Audit tamper evidence, not tamper proof**: chain heads are not anchored outside the database; evidence rows are not chained.
- **One shared analyst token** and a self-declared analyst name; no per-user identity or roles.
- **Execution is a simulation** by design: there are no firewall / directory / EDR connectors.
- Hermes adds its own ~8 KB identity prompt; Linux / macOS / WSL2 and Python 3.11-3.13 only.

---

## 8. Next steps

- Real SIEM integration: pull alerts from the Wazuh API (and push status back), replacing the file-based intake.
- Real threat intelligence and CVE APIs (e.g. AbuseIPDB, NVD) behind the same tool schemas, with caching, rate limits and client-side timeouts.
- More detection scenarios (lateral movement, malware, web attacks) and multi-host correlation.
- An analyst UI (queue, report view, one-click approve / reject) on top of the existing API.
- RBAC and per-analyst identity (SSO / OIDC), a two-person rule for high-impact actions, real connectors with a dry-run mode.
- Anchor the audit chain heads in a write-once store; chain the evidence table.
- Model evaluation at scale: more scenarios x more runs per model, tracked over time, to choose and tune the model.

---

## 9. Final submission checklist

The brief's section 9, item by item:

| Checklist item | Where |
|---|---|
| GitHub repository with organized source code and meaningful commit history | this repository; history: Day 1 (10 commits), one commit each for Days 2-5, one review follow-up |
| README with prerequisites, setup, configuration and run instructions | [Quickstart](#1-quickstart), [command reference](#10-command-and-api-reference) |
| Architecture diagram and brief explanation of the Hermes agent / tool design | [section 2](#2-architecture-and-hermes-design), [`docs/architecture.md`](docs/architecture.md), [`docs/hermes-design.md`](docs/hermes-design.md) |
| At least three implemented tools with schemas and test cases | four evidence tools ([Day 2](#day-2-implement-tool-calling)), [`schemas/tools/`](schemas/tools/), [`tests/test_evidence_tools.py`](tests/test_evidence_tools.py) |
| End-to-end demo of the account-compromise scenario | `scripts/demo.sh`, [`docs/demo-script.md`](docs/demo-script.md) |
| Sample incident report with evidence references | [`docs/samples/`](docs/samples/README.md) |
| Audit logs and human-approval demonstration | [Day 4](#day-4-reporting-audit-and-safe-response-controls), `scripts/demo.sh` |
| Known limitations, security considerations and proposed next steps | sections [6](#6-security-considerations), [7](#7-known-limitations), [8](#8-next-steps) |

Scoring criterion -> implementation -> test or demo step: [`docs/assessment-mapping.md`](docs/assessment-mapping.md). Review against the brief's constraints: [`docs/review-checklist.md`](docs/review-checklist.md).

---

## 10. Command and API reference

```bash
# the full flow (plan -> investigate + assess -> report); the agent can only REQUEST actions
python -m soc_agent run data/alerts/account_compromise.json                       # NVIDIA (key in .env)
python -m soc_agent run data/scenarios/benign/alert.json --data-dir data/scenarios/benign --provider mock
python -m soc_agent run data/alerts/account_compromise.json --provider mock --fault lookup_ip:timeout

# analyst path (never reachable by the agent); execution is SIMULATED
python -m soc_agent actions list [--investigation INV-...]
python -m soc_agent actions approve ACT-... --analyst "Your Name" --reason "..."
python -m soc_agent actions reject  ACT-... --analyst "Your Name" --reason "..."
python -m soc_agent actions execute ACT-... --analyst "Your Name"   # refused unless approved
python -m soc_agent close INV-... --analyst "Your Name" --resolution "..."

# reports and audit
python -m soc_agent report INV-... [--format md|json]   # latest version (updated after each decision)
python -m soc_agent history | audit INV-... [--full] | export INV-... | verify-audit

# single phases and single tools (Days 1-3), same wrapper
python -m soc_agent plan|investigate|analyze <alert.json> [--provider mock]
python -m soc_agent tool search_logs '{"source": "wazuh", "account": "j.mehta", "limit": 5}'

# HTTP API (FastAPI, docs at http://127.0.0.1:8000/docs)
python -m soc_agent serve
curl -s -X POST "http://127.0.0.1:8000/alerts/run?provider=mock" -H "Content-Type: application/json" \
     -d @data/alerts/account_compromise.json
curl -s "http://127.0.0.1:8000/investigations/INV-.../report?format=md"
curl -s -X POST http://127.0.0.1:8000/actions/ACT-.../approve -H "X-Analyst-Token: $ANALYST_API_TOKEN" \
     -H "Content-Type: application/json" -d '{"analyst": "Your Name", "reason": "..."}'
```

API: `GET /health`, `POST /alerts/validate`, `POST /alerts/run|plan|investigate|analyze` (`?provider=nvidia|mock`; `run` and `analyze` also `&case=<scenario folder>`), `GET /runs/{id}[/trace|/assessment]`, `GET /investigations[/{id}[/report|/audit]]`, `GET /actions`, analyst-only `POST /actions/{id}/approve|reject|execute` and `POST /investigations/{id}/close` (token, `secrets.compare_digest`; 401 / 409 / 503). A failed phase answers 502 with the error and an actionable `hint`. Exit codes: 0 ok, 1 failed run or refused analyst action, 2 bad input or configuration.

---

## 11. Project layout and further documentation

```
├── src/soc_agent/            cli.py, api.py (entry points); config.py, errors.py (settings, setup hints)
│   ├── alerts.py             Day 1  intake: Wazuh -> normalized alert, validation
│   ├── hermes_runtime.py     Day 1  locked-down Hermes AIAgent per phase
│   ├── planner.py            Day 1  investigation plan
│   ├── investigator.py       Day 2  investigation phase and tool-call trace
│   ├── correlate.py, severity.py, assessor.py   Day 3  timeline / facts / gaps, rubric, assessment
│   ├── report.py, reporter.py, store.py, approvals.py   Day 4  report, audit trail, analyst path
│   ├── prompts.py, scenarios.py, mock_llm.py   prompts; scenario checks; offline MOCK LLM (labelled)
│   └── tools/                base.py (the wrapper), planning (Day 1), evidence + investigation (Day 2),
│                             assessment (Day 3), actions + reporting (Day 4)
├── schemas/                  alert, plan, evidence log, findings, assessment, incident report; tools/<tool>.{input,output}.json
├── data/                     alerts/, logs/, intel/ (MOCK), assets/, scenarios/<name>/ (SYNTHETIC), mitre_catalog.json
├── tests/                    offline pytest suite; scenarios/<name>/expected.yaml
├── scripts/                  demo.sh, run_scenarios.py, make_test_report.py, check_flaky.sh, verify_clean_room.sh,
│                             package_submission.sh, check_secrets.py, make_synthetic_logs.py
├── docs/                     architecture, hermes-design, tools, severity, security, assessment-mapping, review-checklist,
│                             demo-script, test-report, samples/, results/ (NVIDIA raw results), history/ (Days 1-4)
└── .github/workflows/ci.yml
```

| Document | What it covers |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | components, end-to-end sequence diagrams, responsibilities, what is sent to the LLM |
| [`docs/hermes-design.md`](docs/hermes-design.md) | how Hermes is configured and locked down |
| [`docs/tools.md`](docs/tools.md) | every tool: inputs, outputs, checks, failure handling |
| [`docs/severity.md`](docs/severity.md) | severity and confidence rubric |
| [`docs/security.md`](docs/security.md) | threat model, controls, tests, residual risks |
| [`docs/test-report.md`](docs/test-report.md) | generated test results |
| [`docs/demo-script.md`](docs/demo-script.md) | the 5-10 minute final demo |
| [`docs/assessment-mapping.md`](docs/assessment-mapping.md) | scoring criteria -> implementation -> proof |
| [`docs/history/`](docs/history/README.md) | per-day demo scripts, Days 1-4 |
| [`CHANGELOG.md`](CHANGELOG.md) | summary of every day and the review follow-up |
