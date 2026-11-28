# AnkaRe — Antigravity MCP model adapter

Date: 2026-11-21
Workspace branch: `feat/local-orchestration-core` (dirty pre-existing worktree; **no commit or push**).

## Goal

Call the already authenticated **official Antigravity CLI** through a locally hosted MCP stdio bridge as a decision adapter for AnkaRe roles. User chooses an explicit model slug for each role. AnkaRe does not extract OAuth tokens, create API keys, or use private model endpoints.

## Modules

- `app/ankare_antigravity_mcp_bridge.py`: MCP server with `antigravity_models` and `antigravity_complete`; calls `~/.gemini/bin/agy` with selected `--model`, `--mode plan`, and `--json-schema`.
- `app/rea_antigravity_adapter.py`: MCP stdio client and schema-validated AnkaRe decision adapter.
- `app/rea_model_capabilities.py`: pinned transport/capability snapshot for `antigravity`.
- `app/rea_role_policy.py`: role policy validation/catalog, execution adapter factory and pre-dispatch model catalogue check.
- `app/rehkc_role_panel.py`: **Antigravity modellerini listele** button; role manual provider/model selection.
- `tests/test_antigravity_mcp.py`: deterministic tests for policy, grants, model pins, output validation, no repeat on unresolved request.

The original local LM Studio, Ollama and ChatGPT OAuth paths remain available. No global routing policy change; this connector is deliberately restricted to explicit role assignments.

## GUI use

**Current admission after integration audit:** the catalogue is available, and
saved assignments remain readable. Starting a new decision is blocked because
the CLI's plan mode and schema-constrained result do not disable native tools.
The procedure below records the initial acceptance setup. It is not an active
execution path.

In the goal-oriented analysis dialog:

1. Choose target, static tool/engine and goal as before.
2. Enable **Rol bazlı sabit atamaları kullan**.
3. Click **Antigravity modellerini listele** to read the authenticated CLI model list (metadata only).
4. For each desired Planner/Analyst/Critic/review role, set **Manuel**, select **Antigravity (MCP)** and an exact model slug. Unassigned other roles must retain valid profiles.
5. Enable **Buluta amaç ...** and **Buluta TaskContract ...** grants. Enable excerpt sharing only if required and explicitly desired.
6. Start; AnkaRe's immutable role policy, SQLite ledger and local JSON validators remain in charge.

Only a CLI-signed-in Google account is needed; the CLI obtains its entitlement from the account. This integration does not create a new AnkaRe OAuth flow.

## Verified 2026-11-21

- CLI model catalogue: 23 choices including six Claude choices.
- Direct CLI: Sonnet answered `ANKARE_BRIDGE_PROBE_OK`.
- Standalone MCP: Sonnet/Opus/Gemini role smoke tests passed.
- `agy --json-schema`: real JSON result validated.
- New `AntigravityMcpAdapter`: real Sonnet generated a locally validated schema-constrained response.
- Real AnkaRe `DECISION_SCHEMA`: response was accepted; `assessment=insufficient`, `actions=[]`, `evidence_refs=[]` without input evidence.
- **Actual RunCoordinator + RoleModels + MeteredAdapter + SQLite**: the Planner role dispatched to Sonnet via MCP and persisted one `routing_inference_receipt`. Replaying the identical request reused its completed receipt; adapter call count stayed 1.
- 50 selected regression tests passed, 23 subtests passed, one case deselected due to missing PyQt5 dependency.
- Python syntax compilation and `git diff --check` passed.

## Limitations and pending

- The CLI reply proves success and records the **requested model**, but provides no independent attestation of the actual model used. All model identities explicitly mark `actual_model_verified=False`; do not use this transport for assurance requirements that demand independently verified model identity.
- CLI is an *agent runtime*, not a direct raw inference service. `--mode plan` and prompt instructions reduce tool activity but do not cryptographically guarantee no tools; only the adapter's returned schema decision is admitted by AnkaRe.
- Subscription usage and permissions depend on the Google account signed into the official CLI. AnkaRe does not bind the current Google account identity or prove quota remaining; account changes between runs can change entitlements.
- Remote request timeout/error after dispatch is unresolved; the adapter **never automatically retries**. Manual reconciliation required.
- The role-panel code compiled, but **GUI execution tests were blocked** because `PyQt5` is not installed in the current Kubuntu Python 3.14 environment. No system packages were installed.
- Full real PE/ELF end-to-end multi-step Ghidra/RetDec/radare2 analysis was **not executed** in this acceptance run. Real-role smoke tests and one complete SQLite role decision/replay were executed.
- Third-party app bridging may be outside provider-supported use. This test does not establish authorization by Google; evaluate the applicable platform terms separately.

## Evidence and recovery

Separate working artifacts and live role acceptance fixture:
`../ankare-antigravity-mcp-20261121/`.

The previous contents of the three modified AnkaRe sources were copied to:
`../ankare-antigravity-mcp-20261121/pre-integration-backup/`.

No commit or push was made; no pre-existing working-tree experiments were deleted.


## Headless CLI mode — verified 2026-11-21

**Antigravity IDE GUI does not need to be open.** AnkaRe launches the installed official `agy` CLI on demand through the existing MCP stdio bridge. `agy models` and `agy --model ... --print=... --json-schema=...` finish as ordinary subprocesses. No GUI launch, GUI automation, background daemon, permanent CLI instance, or extra API key is required.

- `AntigravityMcpAdapter.prepare()` now reports `gui_required=False`, `cli_launch="on_demand"`, `cli_persistent=False`. These are *runtime mode flags*, not proof that the selected model is genuinely attested.
- The Qt role-panel catalogue notice explicitly explains that the GUI is unnecessary and the CLI is started and stopped automatically.
- `tests/test_antigravity_headless.py` deterministically protects the no-GUI CLI commands, on-demand lifecycle, readiness flags and fail-closed catalogue behavior.
- A genuine AnkaRe `AntigravityMcpAdapter` role call **with GUI closed before and after** returned schema-valid `{"marker":"ANKARE_GUILESS_INTEGRATED"}`. The response was attributed to the **requested** `claude-sonnet-5-5-medium` CLI slug; the actual model identity remains independently unverified.
- Machine evidence: `../ankare-antigravity-mcp-20261121/gui-independent-acceptance.json`.
- Selected deterministic run: **30 passed, 6 subtests passed**; syntax compilation and `git diff --check` passed.

The existing bridge module was **not edited** for this mode: it already supported GUI-independent subprocess startup, and keeping its contents stable preserves its SHA-256 identity. The historical 96-suite `quote_total` source pin predates the Antigravity integration and does not certify the merged tree.


## 2026-11-22 — Operator-authorized role decisions restored

The earlier decision-blocked section above is historical and is superseded
for explicitly selected roles by this update. The existing official Antigravity
CLI -> MCP bridge -> AnkaRe decision adapter is enabled again, without direct API
keys, private model endpoints, or new subscriptions.

- The operator may select Antigravity Gemini/Claude in an AnkaRe agent role or
  in one of three operator-preauthorized fallback slots. Local model defaults
  remain unchanged. Evidence, recovery, and LAB operation routing remain in
  the existing AnkaRe core.
- The unmodified legacy bridge ankare_antigravity_mcp_bridge.py has SHA256
  1df4669ac7463bf789ecb29732dc0a5725e14393620d4087acf42c6158d76cbf.
  Old path+hash pinned profiles remain readable. New bridge
  ankare_antigravity_mcp_bridge_v2.py admits up to 30,000 input characters and
  newly catalogued profiles use 32,768 context budget.
- A real Gemini Neon MCP completion returned schema-valid ANKARE_TEST_OK.
  The model is requested by CLI slug; actual provider model identity is not
  independently attested.
- New full completed RUN c6eb8c3dd9504e6eb7565478603755a0 used Antigravity
  Gemini Planner + local Gemma4 Analyst/Analyst Review/Critic and real VM116
  IDA MCP pseudocode. Four routing inference receipts succeeded, 52 evidence
  events were persisted, and SQLite integrity_check returned ok.
- Prior size-limited trial 5458eb34d4a341e8bc1063b23b4932bd remains
  approval_required with its original evidence intact.
- Read-only postflight VM116 SHA256 of original Notepad PE and IDB matched the
  preflight baseline. The persistent IDA tunnel was not restarted.
- This completed acceptance was started by a direct CLI harness, not GoalDialog.
  A UI-style CLI --resume on this specific state failed with One goal root
  required because the UI-specific workflow tag is absent; the failed attempt
  generated no new inference/evidence/IDA calls. Existing GUI recovery
  acceptance is documented separately in ankare-vm116-ordered-bench-20261122.

### Boundary distinction

Antigravity CLI itself still launches on Kubuntu. Its separate working directory
is not a virtual-machine sandbox. Native operations selected by AnkaRe in the
above RUN took place in VM116 via the existing IDA MCP bridge. This does not
prove that arbitrary built-in CLI terminal, file or GUI tool calls execute in
VM116. Plan mode and a prompt that asks the model not to use tools do not
provide that stronger guarantee. Unrestricted agent-native commands wholly
inside a LAB remain a separately unverified execution mode.


## 2026-11-22 — V3 verified terminal quota fallback

Model placement: Gemini/Claude run via authenticated Antigravity CLI on Kubuntu;
local models run in their existing runtimes. When a model requests AnkaRe native
analysis operations, the existing registered LAB dispatcher executes those on the
operator-selected VM116. **Do not interpret this as a requirement to install
cloud models or Antigravity inside VM116.** The Antigravity CLI's own optional
terminal/filesystem MCP tools are not equivalent to AnkaRe's LAB operations.
Only AnkaRe-managed native analysis operations have the demonstrated LAB
execution guarantee.

The pinned V1/V2 bridges and past RUN records were left byte-identical. A
separately hashed V3 bridge handles a *verified terminal CLI rejection*: a
nonzero official CLI exit with HTTP 429, RESOURCE_EXHAUSTED and quota/limit
diagnostics. The V3 MCP response carries a narrow typed error envelope without
raw prompts, stderr or credentials. AnkaRe validates exact schema, pinned
bridge path, requested-model match, terminal status and error type; it raises
ProviderRejected with http_status=429, which makes only operator-selected
fallback bench entries eligible.

Any unrecognized response, generic exit 3, network uncertainty, post-send
timeout or ambiguous failure remains InferenceUnresolved and cannot silently
advance the ordered bench. V1/V2 clients remain accepted for old RUN recovery;
unmodified older bridges do not assert V3 terminal quota proof.

Real online probes (2026-11-22):
- claude-sonnet-5-5-medium: HTTP 429 RESOURCE_EXHAUSTED, converted to
  ProviderRejected with quota_exhausted=true; Claude inference not accepted.
- gemini-4-neon-medium: V3 structured completion ANKARE_V3_OK succeeded.
- Separate controlled VM116 IDA fixture: a definitive Claude quota refusal
  advanced to a preapproved Ollama backup and completed without duplicating
  the IDA operation. This was a scripted provider failure, not a second
  live Claude plus real VM116 acceptance.
- The selected 24-module regression suite passed 365/365. Previous 395-test
  Gemini GUI acceptance remains a separate, untouched baseline.

No new API keys, paid API account, implicit role assignment, model download,
LM Studio setting changes or new LAB worker was introduced. V3 simply defaults
for NEW Antigravity model catalogue/role assignments; existing V1/V2 pins survive.
