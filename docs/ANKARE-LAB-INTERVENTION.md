# AnkaRe — Operator-authorized LAB role intervention & LAB tools (2026-11-22)

This binds operator-granted per-role **LAB geniş** (`full_intervention`) authority to registered, typed, versioned Windows LAB operations on the **operator-selected LAB VM**. It does not change where an AI model runs. Antigravity, ChatGPT OAuth, Ollama, and LM Studio remain on Kubuntu / configured endpoints. Real Windows RE/terminal/filesystem tool operations run strictly on the selected Windows LAB VM over the enrolled Worker identity and pinned SSH channel — never on the local Kubuntu host.

## Operator control and saved role policy

The per-role checkbox is **LAB geniş** (default **OFF**). It is unavailable for `semantic` and `critic-final` (inactive in the present static flow).

- **When OFF (default)**:
  - Ordinary read-only/static analysis behavior and the per-RUN 2-dispatch native cap remain intact.
  - None of the expanded LAB terminal, filesystem, or RE tool execution operations (`lab_terminal_exec`, `lab_fs_*`, `lab_tools_discover`, `lab_tool_run`) are exposed in the agent decision schema or admitted for execution.
- **When ON for an explicit role (e.g., `analyst`) with a selected remote LAB**:
  - Modern role-policy schema `rea.role-policy/2` records `full_intervention: true` for that role and consistent top-level `authority.full_intervention: true`. Legacy `/1` policies cannot expand authority.
  - Both Goal GUI and CLI refuse `full_intervention: true` without an operator-selected LAB binding *before launching model inference*.
  - The executing role may bypass the 2-dispatch cap AND plan/invoke the 11 registered, versioned (`v1`) Windows LAB operations (`app/rea_lab_tools.py` + SHA256-pinned `app/lab_templates/windows_lab_tools_v1.ps1`), alongside any attached IDA MCP sidecar (`LabIda`).

## Registered LAB geniş operations (`rea.lab-tools-manifest/1`, v1)

All operations execute strictly on the selected Windows LAB VM (`execution_host=selected-windows-lab-ssh`), with JSON input passed only via SSH stdin (never interpolated into host SSH argv):

- **Terminal**: `lab_terminal_exec` (`interpreter`: `powershell` or single-line `cmd`, `input_text`, `working_dir`, `timeout_seconds` 1..60)
- **Filesystem (read)**: `lab_fs_list`, `lab_fs_stat`, `lab_fs_read` (bounded <=64 KiB, `utf8`/`base64`), `lab_fs_hash` (SHA256)
- **Filesystem (mutate)**: `lab_fs_write`, `lab_fs_copy`, `lab_fs_move`, `lab_fs_remove` (all capture before/after existence, size, and SHA256; refuse traversal, UNC/device paths, ADS, wildcards, reparse points/junctions, drive roots, Windows system directories, enrolled `C:\ProgramData\REA-Lab-*` Worker directories, protected target PE/IDB paths, and any path outside optional `--lab-write-root`)
- **RE/Debug Tooling**: `lab_tools_discover` (read-only literal catalog verification of installed tools — never fabricates missing tools), `lab_tool_run` (launches only verified catalog executables directly with `UseShellExecute=false` and argv quoting — never executes uncataloged binaries)

## Authority, idempotency, and unresolved-outcome guarantees

Every LAB tool invocation enforces:
1. Pinned `rea.role-policy/2` with `authority.full_intervention == true` and matching `target_sha256`.
2. Exact executing role's `full_intervention == true` from a real accepted `agent_decision` evidence ID whose `actions` list contains the exact operation and parameters (owner role mismatch and tampered actions are refused).
3. Exact selected remote LAB `machine_id` (foreign LABs and `local` Kubuntu are refused) and live Worker `capabilities` verification (`worker_id`, `machine_id`, `manifest_sha256`).
4. Durable pre-send dispatch checkpoint (`lab-tool-dispatch/<operation_id>`) recorded before SSH I/O, plus `lab-full-intervention-admission/<key>` checkpoint and atomic terminal commit (`lab_tool_completion`, `lab_tool_observation`, `tool_result`).
5. **No automatic retry on unknown outcome**: if SSH times out, drops, or returns invalid output after send, the task remains unresolved (`approval_required`) and is never automatically retried. Completed terminals replay from SQLite without redispatch.

## Honest security boundary (no false sandbox claim)

- **Kubuntu host isolation**: All `lab_*` tools execute strictly on the selected Windows LAB VM; host SSH argv never contains user/model input.
- **Typed filesystem guards**: `lab_fs_*` operations enforce literal Windows paths, reject reparse points, and protect original target PE/IDB, Windows system directories, and permanent REA Worker directories.
- **No OS kernel sandbox for terminal/tool execution**: When an operator explicitly grants `LAB geniş`, `lab_terminal_exec` and `lab_tool_run` execute with the OS privileges of the enrolled Windows LAB account (on VM 116, `DESKTOP-NJBULQ6\rea-lab`, which is elevated). PowerShell/CMD commands are audited and time-bounded, not kernel-sandboxed.

## Backward compatibility

- Existing `rea.role-policy/1` and `rea.role-policy/2` documents, saved `run.json`/`lab-selection.json`/`lab-ida-config.json` bundles, permanent SCM Worker (`rea.lab-ssh-client/2`, `lab.file.sha256`), and earlier completed RUNs (including `1c8870708eb3403d930c79407cf0229f`) remain intact and reopen offline without migration.


## Win32 path-alias hardening (2026-11-22)

The selected LAB file-tool path validation now rejects ambiguous Win32
spellings in BOTH the Kubuntu Python validator and the Windows PowerShell
template:

- DOS 8.3 short-name aliases with tilde (C:\PROGRA~1 maps to C:\Program Files on real VM116)
- Trailing dot or space per component (C:\Windows. maps to C:\Windows on real VM116)
- Reserved DOS device names (CON, PRN, AUX, NUL, COM1..9, LPT1..9)
  and repeated internal path separators
- Previously refused traversal, UNC/device namespaces, ADS and reparse points
  remain disallowed

The compressed loader was shortened without relaxing the 7600-character
SSH EncodedCommand limit (maximum compiled operation 7552 characters).
Normal read operations and invalid alternate spellings were checked against
real VM116 with the pinned SSH host key.

The role authorization additionally checks that the cited accepted decision
was authored by the role named in its payload and explicitly cited as a
parent of this exact task invocation.

These are typed-path guards, NOT an OS kernel sandbox: administrator-level
LAB terminal / tool invocations can bypass file API constraints. No race-free
native handle canonicalization or interactive GUI debugger automation is
claimed.
