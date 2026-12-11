# Resilient RPA Control Plane

An enterprise **Billing & Legacy Mainframe Synchronization Control Plane** engineered with Site Reliability Engineering (SRE) and Application Security (AppSec) primitives: **7-tier fail-closed rollout safety**, **allow-listed canary fencing**, **self-healing simulated 5250-style terminal orchestration**, **direct IMAPS 2FA OTP extraction**, **strict SQL `rowcount > 0` invariants**, **DLP log sanitization**, and **atomic JSON telemetry**.

---

## Overview

Traditional RPA scripts couple fragile UI automation directly to production databases and live notification channels, turning minor session drops or configuration mistakes into duplicate transactions and silent data corruption.

`resilient-rpa-control-plane` isolates operational risk behind a deterministic control plane:

- **Fail-Closed 7-Tier Safety (`0..6`)**: Defaults to `simulation` (`Level 0`) on missing, contradictory, or out-of-range configuration. Each tier unlocks exactly one capability boundary (terminal observation, canary terminal writes, isolated portal 2FA, SQL read-only inspection, atomic SQL writes, or canary webhooks).
- **Strict Canary Fencing**: Levels `2` and `3` enforce an allow-list capped at 2 accounts backed by cross-platform file locks (`msvcrt` / `fcntl`) and atomic JSON state persistence. Uncertain outcomes permanently consume quota to prevent blind duplicate retries.
- **Transactional Queue & `rowcount > 0` Invariants**: `SqliteQueueGateway` (interchangeable with `MySqlQueueAdapter` via `QueueRepository`) uses optimistic version locking (`WHERE version = ?`), multi-layer SQL token inspection at `Level 4`, and explicit `UncertainTransactionError` halts (`-1` semantics) if a socket drops mid-commit.
- **Self-Healing 5250-Style Terminal Runtime**: Includes an offline 24x80 deterministic simulator (`MockTerminal5250`), row-24 error inspection, deterministic escape recovery (`RESET -> F3 -> F2 -> SHIFT_ESC + 2 + ENTER`), and a background `RuntimeWatchdog` heartbeat monitor.
- **Direct IMAPS OTP Reader**: Uses `imaplib.IMAP4_SSL` with UID cursors (no locale-dependent `SINCE`), NFKD header normalization, CSS hex-color stripping, and bounded cooperative polling—tested 100% offline against `MockImapOtpProvider`.
- **Non-Blocking Webhook Dispatch & Atomic Telemetry**: `AsyncWebhookNotifier` offloads alert I/O to a daemon queue thread (keeping main-thread dispatch overhead `< 0.15 ms` even under simulated `25 ms` sink latency), while `MetricsStore` persists counters via temp-file + `fsync` + `os.replace`.

---

## Architecture

### 7-Tier Graduated Rollout Policy (`stateDiagram-v2`)

```mermaid
stateDiagram-v2
    [*] --> Level0_Simulation : Default / Fail-Closed Guard
    Level0_Simulation --> Level1_TerminalObserve : RPA_MODE=staging, LEVEL=1
    Level1_TerminalObserve --> Level2_CanaryWrite : LEVEL=2 (Max 2 Accounts)
    Level2_CanaryWrite --> Level3_PortalIsolated : LEVEL=3 (2FA / Portal)
    Level3_PortalIsolated --> Level4_StorageReadOnly : LEVEL=4 (SELECT Guard)
    Level4_StorageReadOnly --> Level5_AtomicPilot : LEVEL=5 (rowcount > 0)
    Level5_AtomicPilot --> Level6_WebhookCanary : LEVEL=6 (Canary Alerts)
    Level6_WebhookCanary --> Production : RPA_MODE=production (No Level Override)

    Level1_TerminalObserve --> Level0_Simulation : Invalid Config / Conflict
    Level4_StorageReadOnly --> Level0_Simulation : Mutating SQL Rejected
```

### Control Plane Execution Loop (`flowchart TD`)

```mermaid
flowchart TD
    CFG["Fail-Closed Config & RolloutPolicy"] --> ORCH["ControlPlaneOrchestrator"]
    WD["RuntimeWatchdog (Heartbeat Monitor)"] <--> ORCH
    CANARY["CanaryExecutionController (File Lock + Quota)"] <--> ORCH

    ORCH -->|"Optimistic Lock + rowcount > 0"| SQL["QueueRepository (SQLite / MySQL Adapter)"]
    ORCH -->|"24x80 Buffer & Function Keys"| TERM["TerminalProtocol (MockTerminal5250)"]
    TERM --> VER["ScreenVerifier (Row-24 & Escape Recovery)"]
    VER -->|"Self-Healing Re-Auth / Escape"| ORCH

    ORCH -->|"UID Cursor Polling"| IMAP["ImapOtpReader (IMAPS / MockImapOtpProvider)"]
    ORCH -->|"Temp + fsync + os.replace"| MET["MetricsStore (Atomic JSON)"]
    ORCH -->|"Non-Blocking Queue + DLP Scrub"| NOTIF["AsyncWebhookNotifier"]
    DLP["LogSanitizer (DLP Regex Filter)"] --> NOTIF
```

---

## Tech Stack

- **Language:** Python 3.11+ (stdlib-first core; zero mandatory third-party runtime dependencies)
- **Storage:** `sqlite3` (WAL mode + optimistic locking) & `PyMySQL`-compatible `MySqlQueueAdapter`
- **Terminal & Macros:** In-memory 24x80 `MockTerminal5250` + `xml.etree.ElementTree` HAScript compiler
- **2FA Auth:** `imaplib.IMAP4_SSL` + `ssl` + RFC 2047 MIME normalization + `MockImapOtpProvider`
- **Concurrency:** `threading` Watchdog & Daemon Queue Webhook Dispatcher
- **Quality & Typing:** `pytest`, `ruff`, `mypy --strict`

---

## Reliability & Chaos Benchmarks

Measured offline with `python scripts/run_chaos_simulation.py` (with `25.0 ms` simulated downstream webhook I/O latency):

| Chaos Scenario | Faults Injected | Orders Processed | Recovery / Pass Rate | Measured Elapsed |
|---|---|---|---|---|
| **Session Expiration & Transport Drop** | `SESSION_EXPIRED` (x2), `TRANSIENT_DISCONNECT` | 5 / 5 | **100.0%** (auto re-auth) | 175.50 ms |
| **Row 24 Error, `X II` Lock & `F9` Timeout** | `ROW24_ERROR`, `INPUT_INHIBITED`, `F9_TIMEOUT` | 5 / 5 | **100.0%** (escape + retry) | 204.40 ms |
| **SQLite Lock & Uncertain Commit Guard** | `db_lock` (x2), `uncertain_commit` (-1) | 2 recovered + 1 halted | **100.0%** (`duplicate_retry_prevented=true`) | 219.13 ms |
| **Delayed IMAPS OTP & Watchdog** | `IMAP4.abort`, delayed poll #4/#7, stuck beat | 2 / 2 + 1 watchdog trigger | **100.0%** | 148.94 ms |
| **Non-Blocking Webhook Main-Thread SLA** | `25.0 ms` simulated downstream sink I/O | All scenario alerts | **0.0654 ms** avg / **0.1106 ms** max (`< 5 ms` SLA) | — |

---

## Project Structure

```text
resilient-rpa-control-plane/
├── pyproject.toml
├── .env.example
├── .gitignore
├── README.md
├── scripts/
│   ├── generate_mock_data.py
│   └── run_chaos_simulation.py
├── src/rpa_control_plane/
│   ├── __init__.py
│   ├── __main__.py
│   ├── cli.py
│   ├── config.py
│   ├── safety/
│   │   ├── rollout_policy.py
│   │   ├── canary_queue.py
│   │   └── log_sanitizer.py
│   ├── storage/
│   │   └── queue_gateway.py
│   ├── terminal/
│   │   ├── adapter.py
│   │   ├── macro_compiler.py
│   │   └── screen_verifier.py
│   ├── auth/
│   │   └── imap_otp_reader.py
│   └── runtime/
│       ├── orchestrator.py
│       ├── watchdog.py
│       ├── metrics.py
│       └── notifier.py
└── tests/
    ├── conftest.py
    ├── test_rollout_safety_levels.py
    ├── test_canary_isolation.py
    ├── test_log_sanitizer_dlp.py
    ├── test_queue_rowcount_invariants.py
    ├── test_terminal_self_healing.py
    ├── test_macro_compiler.py
    ├── test_imap_otp_reader.py
    └── test_watchdog_and_notifier.py
```

---

## One-Command Quickstart

```bash
# 1. Install package and dev tools
pip install -e ".[dev]"

# 2. Seed synthetic SQLite queue & sample XML macro
python scripts/generate_mock_data.py

# 3. Run in Level 0 Simulation (or Level 4 Read-Only SQL Audit)
python -m rpa_control_plane run --mode simulation --max-orders 4
python -m rpa_control_plane run --mode staging --safety-level 4 --max-orders 2

# 4. Run chaos simulation & compile declarative 5250 XML macros
python scripts/run_chaos_simulation.py
python -m rpa_control_plane compile-macros --task close_service_ticket --orders ORD-9001 ORD-9002

# 5. Run full quality gates
ruff check .
mypy src
pytest -v
```
