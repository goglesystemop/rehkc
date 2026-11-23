# AnkaRe / REHKC — Interactive Session 1 x64dbg GUI Controller (`rea.x64dbg-gui/1`)

## 1. Purpose & Headless-First Policy

- **Existing W5-A / W5-B headless x64dbg** (`app/rea_x64dbg.py`, `app/rea_lab_windows_debugger.py`, `app/rea_x64dbg_advanced.py`) remains completely intact and is **preferred** whenever non-interactive headless execution suffices.
- **Interactive Session 1 x64dbg GUI** (`app/rea_lab_x64dbg_gui.py`) serves intrinsically interactive GUI debugging workflows where `x64dbg.exe` must run visibly inside Windows Console **Session 1** (`WinSta0\Default`), never in Session 0 and never on the local Kubuntu host.
- **Procmon GUI automation** is secondary and remains read-only discovery only until separately implemented and verified.

## 2. Verified Architecture (No Third-Party Binary Downloads, No Unauthenticated TCP Ports)

1. **Interactive Session 1 Launch Broker (`app/lab_templates/windows_x64dbg_gui_broker_v1.py`)**:
   - Invoked through a thin, SHA256-pinned PowerShell SSH entrypoint (`app/lab_templates/windows_x64dbg_gui_ctl_v1.ps1`, <= 7,600 chars OpenSSH argv budget) over the existing host-key-pinned SSH transport.
   - Verifies Console Session 1 (`WTSGetActiveConsoleSessionId() == 1`), `WTSActive`, matching User SID, `explorer.exe` in Session 1, and unlocked desktop (`LogonUI.exe` absent + inside Session 1 `OpenInputDesktop` == `"Default"`). If locked, disconnected, or logged off, fails closed (`blocked`). Never attempts auto-login, UAC bypass, or killing unrelated GUI windows.
   - Stages an isolated temporary copy of `C:\Tools\x64dbg\release\x64` into `%LOCALAPPDATA%\Temp\REA-X64DBG-GUI-<token>\runtime\` with explicit User-SID DACL (`icacls /inheritance:r`) and **zero third-party plugins** (original `C:\Tools\x64dbg` stays 100% untouched).
   - Launches `x64dbg.exe -userdir <session_dir>\userdir` inside Session 1 via a temporary, uniquely named `LogonType=Interactive` Windows Scheduled Task (`REA-X64DBG-GUI-TASK-<token>`), which is immediately unregistered in a `finally` block and verified absent (`leftover_tasks == []`).

2. **Reviewed Official-SDK Named Pipe Plugin (`app/lab_templates/rea_x64dbg_gui_plugin_v1.cpp`)**:
   - Compiled directly from reviewed source on VM 116 against VM 116's own official `C:\Tools\x64dbg\pluginsdk` (`x64dbg.lib`, `x64bridge.lib`, `_plugins.h`, `bridgemain.h`) using MSVC Build Tools, cached & SHA256-verified by source + SDK digest.
   - Startup self-attestation refuses Session 0 or mismatched User SID.
   - Serves an authenticated **Windows Named Pipe** (`\\.\pipe\REA-X64DBG-GUI-<token>`) with `PIPE_REJECT_REMOTE_CLIENTS`, explicit Win32 DACL `D:P(A;;GA;;;<USER_SID>)`, constant-time 256-bit per-session secret (passed via private DACL file, never argv), and per-call client nonce.
   - Exposes **only** strict allowlisted typed operations via official x64dbg SDK (`DbgCmdExec`, `DbgValFromString`, `DbgMemRead`, `DbgDisasmFastAt`, `DbgGetBpxTypeAt`, `GuiGetWindowHandle`, `GuiCloseApplication`). No arbitrary `DbgCmdExec`, no foreign PID attach, no memory writes/patches, no open TCP/HTTP ports.

3. **Typed Versioned Operations (`rea.x64dbg-gui-manifest/1`, v1)** & Separate Grant Semantics:
   - **Read-only discovery (separate read-only selected-LAB grant — works even when `LAB geniş` is OFF)**:
     - `x64dbg_gui_discover`
   - **Bounded reads on active owned GUI session (`LAB geniş` ON + verified Session 1 readiness)**:
     - `x64dbg_gui_read_registers`
     - `x64dbg_gui_read_memory` (1..256 bytes)
     - `x64dbg_gui_read_disassembly` (1..16 instructions)
   - **Mutating / instrumentation operations (`LAB geniş` ON + verified Session 1 readiness)**:
     - `x64dbg_gui_start` (owned benign fixture copy only)
     - `x64dbg_gui_load_fixture` (verifies CNG BCrypt SHA256 before `init`)
     - `x64dbg_gui_pause`
     - `x64dbg_gui_set_breakpoint` / `x64dbg_gui_remove_breakpoint` (validated hex address or bounded RVA only)
     - `x64dbg_gui_step` (`into` / `over`)
     - `x64dbg_gui_continue` (bounded 1..15s)
     - `x64dbg_gui_stop_and_cleanup` (verifies owned PID + `created_filetime` + image path before teardown; never kills recycled PIDs, borrowed IDA, or user x64dbg; verifies pre/post fixture SHA256 and temp dir removal)

4. **Durable Fence, No Auto-Retry, and Per-Role Gating**:
   - Every dispatch records `x64dbg-gui-dispatch/<operation_id>` BEFORE SSH I/O. Timeout, transport drop, lock, logoff, or lost GUI remains unresolved (`approval_required`) with **zero automatic retry or relaunch**.
   - Confirmed completions commit atomically (`x64dbg_gui_completion`, `x64dbg_gui_observation`, `tool_result`) and replay cleanly on recovery.
   - `LlmAnalysis._decide()` exposes `X64DBG_GUI_SESSION_OPS` ONLY to roles with `full_intervention: true` in `rea.role-policy/2` AND verified `gui_ready == True`.

5. **Multi-Step Agent-Driven Role Orchestration (`--enable-x64dbg-gui`, GoalDialog opt-in)**:
   - **Bounded multi-round budget**: Interactive GUI mode permits `1..6` planning rounds (default `4` via `GoalDialog`) and up to `16` tool calls while preserving `1..2` rounds and existing limits for non-GUI workflows.
   - **Deterministic `x64dbg_gui_state` & schema-pinned `session_token`**: `_decide()` injects a non-secret summary derived from this run's SQLite checkpoints and committed observations (`session_token`, `debugger_pid`, `module_base`, `current_rip`, `pause_seq`, `active_breakpoints`, `observed_instructions`) and pins `session_token` in JSON Schema to the exact active owned token of this run. Stale closed tokens and cross-run/foreign tokens are refused before SSH.
   - **Strict sequential ordering & state-epoch deduplication**: GUI actions in a decision batch execute strictly in listed order via chained `Task.dependencies`. Inspection/stepping ops (`read_registers`, `read_disassembly`, `step`, `continue`) deduplicate within the same debugger `mutation_epoch` and cleanly allow post-step re-inspection after state-advancing mutations.
   - **ASLR-aware breakpoint safety**: `x64dbg_gui_set_breakpoint` requires an already-loaded owned fixture, canonical Win64 user-mode addresses grounded in observed disassembly/RIP vicinity or the fixture's ASLR module range, or a bounded code RVA (`0x1000..0x01000000`).
   - **Lifecycle safety-net cleanup**: On normal completion, budget exhaustion, failure, pause, or abort, `X64DbgGuiController.cleanup_active_sessions()` deterministically stops any still-open owned session of the current run (never touching foreign sessions) and records a durable `x64dbg_gui_cleanup` receipt.
