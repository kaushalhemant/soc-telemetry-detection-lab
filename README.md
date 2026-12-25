# 🛡️ SOC Telemetry & Threat Detection Lab

[![Python Version](https://img.shields.io/badge/python-3.9%2B-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100%2B-009688.svg)](https://fastapi.tiangolo.com/)
[![SIGMA Standard](https://img.shields.io/badge/Rules-SIGMA%20YAML-orange.svg)](https://github.com/SigmaHQ/sigma)
[![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK%20Mapped-red.svg)](https://attack.mitre.org/)
[![CI](https://github.com/kaushalhemant/soc-telemetry-detection-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/kaushalhemant/soc-telemetry-detection-lab/actions/workflows/ci.yml)
[![Tests](https://img.shields.io/badge/tests-pytest%20suite-3fb950.svg)](tests/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)

**Live dashboard:** [soc-telemetry-detection-lab.vercel.app](https://soc-telemetry-detection-lab.vercel.app)

> **A real-time SOC detection engineering lab that ingests host, network, and proxy telemetry, evaluates multi-stage cyber attacks using SIGMA YAML rules and sliding temporal windows, and provides honest benchmark metrics, forensic packet exports, and SIEM query translations (Splunk SPL / Elastic KQL).**

---

## 🏗️ Architecture & Data Flow

```mermaid
flowchart TD
    subgraph Telemetry Sources ["1. Telemetry Sources & Ingestion"]
        A1["🎯 Multi-Stage Attack Simulators<br/>(11 Attack Scenarios, Ground Truth: Attack)"]
        A2["📡 Endpoint Collector Agent<br/>(psutil Processes & Socket Telemetry)"]
        A3["🪟 Windows Sysmon Reader<br/>(EID 1, 3, 5, 22 Native Checkpoint Reader)"]
        A4["🌐 Burp Suite XML Proxy Ingest<br/>(XXE-Safe Parser, Telemetry: Replayed)"]
        A5["🪵 Benign Baseline Traffic Generator<br/>(Normal User Traffic, Ground Truth: Benign)"]
    end

    subgraph Core Engine ["2. Core Detection & Analytics Engine"]
        B1["⚡ Event Normalization & Ingestion Pipeline<br/>(Pydantic LogEvent with Ground-Truth Tracking)"]
        B2["📜 SIGMA Rule Parser & Evaluator<br/>(Field-level & Boolean Condition Matchers)"]
        B3["⏱️ Stateful Sliding-Window Correlator<br/>(Temporal Grouping & Threshold Aggregation)"]
        B4["📊 Trustworthy Metrics Engine<br/>(Strict TP/FP/FN/TN, Zero-Denominator N/A Guards, True MTTD)"]
        B5["🧪 Deterministic Validation Suite<br/>(13 Reproducible Scenarios with Documented Expectations)"]
    end

    subgraph Analyst Tooling ["3. SOC Operations & Forensic Tooling"]
        C1["🖥️ 3-Workflow SOC Workstation<br/>(1. Run Test | 2. Investigate Alert | 3. Explore Rules)"]
        C2["🔄 SIEM Exporters<br/>(Splunk SPL & Elastic KQL)"]
        C3["🦈 Wireshark PCAP Generator<br/>(Valid Binary v2.4 PCAP & Display Filters)"]
        C4["🔌 Burp Suite Repeater Exporter<br/>(Raw HTTP Payloads & cURL Commands)"]
        C5["🗺️ MITRE ATT&CK Navigator Layer<br/>(Technique Coverage Matrix JSON)"]
        C6["📄 Forensic Incident Report Generator<br/>(Structured Incident JSON Audit Records)"]
    end

    A1 --> B1
    A2 --> B1
    A3 --> B1
    A4 --> B1
    A5 --> B1
    B1 --> B2
    B2 --> B3
    B3 --> B4
    B5 --> B1
    B4 --> C1
    B4 --> C2
    B4 --> C3
    B4 --> C4
    B4 --> C5
    B4 --> C6
```

---

## 🎯 What It Detects

The lab provides detection coverage for 11 realistic attack scenarios mapped to **MITRE ATT&CK tactics and techniques**:

### 🔑 Credential Access & Authentication Abuse
* **LSASS Memory Dumping (`T1003.001` | `RULE-011`)**: Detects unauthorized access to `lsass.exe` process memory initiated via `rundll32.exe`, `comsvcs.dll MiniDump`, or memory dumping utilities.
* **Kerberoasting via TGS Request (`T1558.003` | `RULE-010`)**: Identifies anomalous Active Directory Kerberos Ticket Granting Service (TGS) requests querying Service Principal Names (SPNs) with weak RC4-HMAC (`0x17`) encryption.
* **SSH Credential Brute Force (`T1110.001` | `RULE-001`)**: Correlates consecutive failed SSH authentication attempts across a stateful sliding temporal window ($\ge 5$ failures in 30 seconds grouped by source IP).

### 🛡️ Privilege Escalation & Defense Evasion
* **SUID Binary Abuse & Privilege Escalation (`T1548.001` | `RULE-002`)**: Detects setuid permission modifications (`chmod u+s`), unauthorized sudo abuse, and shell executions resulting in effective root privileges (`uid=0`).
* **Process Hollowing & Memory Injection (`T1055.012` | `RULE-008`)**: Catches code injection techniques where system processes (e.g., `svchost.exe`) unmap memory sections (`NtUnmapViewOfSection`) to host malicious code.
* **Security Audit Log Deletion & Tampering (`T1070.002` | `RULE-007`)**: Flags malicious attempts to wipe or suppress critical audit trails (`/var/log/auth.log`, `/var/log/syslog`, or `wevtutil cl`).
* **BYOVD Kernel Driver Tampering (`T1068` | `RULE-009`)**: Detects "Bring Your Own Vulnerable Driver" attacks where signed vulnerable kernel drivers (e.g., `RTCore64.sys`) are loaded to blind endpoint security sensors.

### ⚡ Execution, Persistence & Lateral Movement
* **Webshell & Anomalous Shell Spawn (`T1059.004` | `RULE-003`)**: Flags web server daemon processes (`nginx`, `apache2`, `www-data`) spawning interactive shells (`/bin/sh`, `bash`) or outbound network utilities (`nc`).
* **Crontab Persistence Modification (`T1053.003` | `RULE-004`)**: Identifies unauthorized modifications to scheduled cron jobs (`crontab -e`) pointing to external staging scripts.
* **WinRM & Remote Execution Lateral Movement (`T1021.006` | `RULE-005`)**: Intercepts lateral network hops and remote PowerShell execution via Windows Remote Management (`wsmprovhost.exe`, `psexec`).

### 📡 Command & Control and Exfiltration
* **DNS Tunneling & Covert Exfiltration (`T1071.004` | `RULE-006`)**: Identifies high-frequency encoded DNS TXT/NULL queries directed at attacker-controlled authoritative name servers.

---

## 🔍 Genuinely Functional vs. Simulated Features

To ensure transparency and credibility, this project clearly delineates verified functional capabilities from simulated or lab-scoped mechanisms:

| Feature / Integration | Status | Technical Implementation |
| :--- | :--- | :--- |
| **Wireshark PCAP Generator** | **Verified Genuine** | Generates real binary `libpcap` v2.4 captures with valid Ethernet frames, IPv4 headers, and TCP/UDP payload structures. |
| **Burp Suite XML Importer** | **Verified Genuine** | Parses genuine Burp Suite Proxy HTTP history XML exports with entity resolution disabled (XXE-safe) and 2MB payload limits. |
| **Endpoint Collector Agent** | **Verified Genuine** | `agent/collector.py` collects actual local OS processes, sockets, memory, and CPU metrics via `psutil` and streams HTTP batches. |
| **SIGMA Rule Transpilers** | **Verified Genuine** | Translates SIGMA YAML AST into executable Splunk SPL and Elastic KQL queries. Generates valid MITRE ATT&CK Navigator JSON. |
| **Threat Vector Simulators** | **Simulated / Synthetic** | Generates synthetic syslog, auditd, and Windows event log strings in-memory to trigger rules without executing real exploits. |
| **Ground Truth & Metrics** | **Verified Mathematical** | Calculates Precision, Recall, FPR, and MTTD strictly from labeled events. Never fabricates 100% precision or non-zero MTTD without data. |
| **Serverless Deployment (Vercel)** | **Stateless / Ephemeral** | Vercel executes ephemeral Python lambdas. WebSockets and in-memory caches do not persist across instances. |

---

## 📊 Trustworthy Metrics Engine: Formulas & Definitions

The detection engine tracks performance metrics using rigorous denominator validation:

### 1. Precision
$$\text{Precision} = \frac{\text{True Positives (TP)}}{\text{True Positives (TP)} + \text{False Positives (FP)}}$$
* **Constraint**: If $\text{TP} + \text{FP} = 0$, the dashboard displays **`N/A — insufficient data`**. It will **never** display 100% precision when zero detections have occurred.

### 2. Recall (True Positive Rate)
$$\text{Recall} = \frac{\text{True Positives (TP)}}{\text{True Positives (TP)} + \text{False Negatives (FN)}}$$
* **Constraint**: If $\text{TP} + \text{FN} = 0$, the dashboard displays **`N/A — insufficient data`**. Requires validated attack scenarios with known ground-truth labels.

### 3. False Positive Rate (FPR)
$$\text{FPR} = \frac{\text{False Positives (FP)}}{\text{False Positives (FP)} + \text{True Negatives (TN)}}$$
* **Constraint**: If $\text{FP} + \text{TN} = 0$, the dashboard displays **`N/A — insufficient data`**. Evaluated against validated benign baseline traffic.

### 4. Mean Time to Detect (MTTD)
$$\text{MTTD} = \frac{1}{k} \sum_{i=1}^{k} (\text{Alert Timestamp}_i - \text{Initial Event Timestamp}_i)$$
* **Constraint**: Calculated strictly when valid chronological timestamps exist between the triggering event and the generated alert. If no detections have occurred or timestamps are invalid, displays **`N/A — insufficient data`**.

> **Note on Telemetry Labeling**: Live telemetry ingested from browser clients or external collector agents is categorized as `LIVE` with `ground_truth=None`. It is tracked in total ingested event counts but does not distort benchmark detection metrics without ground-truth labels.

---

## 🖥️ 3-Workflow Workstation Interface

The dashboard is structured around three distinct operational workflows:

1. **🧪 Workflow 1: Run Detection Test**:
   - **Deterministic Validation Suite**: Runs 13 controlled scenarios (11 attack vectors, sub-threshold brute force, and benign traffic) to produce a reproducible audit report with expected vs. actual outcomes and confusion matrix.
   - **Interactive Simulators**: Trigger individual standard and uncommon APT scenarios on demand with instant feedback.
   - **Live Test Stream Console**: Real-time log console showing emitted events and latency.

2. **🔍 Workflow 2: Investigate Alerts**:
   - **Search & Filters**: Search alerts by rule ID, title, MITRE technique, or host. Filter by triage status (`NEW`, `INVESTIGATING`, `ESCALATED`, `CLOSED`), severity, or telemetry source (`SIMULATED`, `LIVE`, `REPLAYED`).
   - **Incident Forensics Modal**: Accessible dialog (`role="dialog"`, `Escape` to close) displaying triggering log evidence, analyst investigation notes, recommended response steps, Splunk SPL, Elastic KQL, Burp Repeater export, and 1-click Wireshark `.pcap` download.

3. **⚙️ Workflow 3: Explore Rules & Integrations**:
   - **SIGMA Rules Catalog**: Inspect all 11 loaded SIGMA YAML detection rules with hot-reload support (`POST /api/rules/reload`).
   - **Forensic Tool Integrations**: Ingest Burp Suite XML proxy logs and review Wireshark filter configurations.
   - **Endpoint Inventory**: Monitor connected nodes, Python agents, and browser clients with hardware specs and heartbeat indicators.

---

## 🚀 Installation & Local Execution

### Prerequisites
* Python 3.9+ (Python 3.11, 3.12, 3.13 supported)
* `pip` package manager

### 1. Local Setup (Recommended)

```bash
# Clone the repository
git clone https://github.com/kaushalhemant/soc-telemetry-detection-lab.git
cd soc-telemetry-detection-lab

# Create and activate virtual environment
# Windows (PowerShell):
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# Linux / macOS:
python3 -m venv .venv
source .venv/bin/activate

# Install dependencies
pip install -r requirements.txt

# Launch engine with hot reload enabled
python setup_and_run.py
```
The console will start at **`http://127.0.0.1:8000`** and automatically open in your default browser.

### 2. Running Automated Tests

Run the full pytest suite covering rule evaluation, metrics calculation, forensic exporters, and live ingest:

```bash
# Run all tests with verbose output
pytest -v

# Or run specific test modules:
pytest tests/test_demo_workflow.py -v # 1-Click Master demo run, reset, reports, deduplication
pytest tests/test_metrics.py -v       # Zero denominators, honest metrics, validator
pytest tests/test_engine.py -v        # Detection rules and sliding windows
pytest tests/test_integrations.py -v  # Wireshark PCAP & Burp XML parsing
pytest tests/test_live_ingest.py -v   # Agent telemetry and device acquisition
```

Test suite baseline: **37 passed in ~6.9s (0 warnings)**.

---

## 🎮 Running a Controlled Demo

### Option A: 1-Click Master Demonstration & Forensic Audit (Recommended for Presentations)
1. Open **`http://127.0.0.1:8000`** in your browser.
2. In **Workflow 1: Run Detection Test**, locate the **1-Click Master Demonstration Runner** card at the top.
3. Click **▶ Run Master Demonstration (50 Calibrated Events)**:
   - Evaluates 8 distinct attack and benign scenarios (SSH brute force, LSASS memory dump, DNS tunneling, privilege escalation, web shell, port scan reconnaissance, stealth evasion, and benign traffic) through the real detection engine.
   - Computes true positive (TP), false positive (FP), true negative (TN), and false negative (FN) classifications.
   - Calculates Precision, Recall, FPR, and Mean Time to Detect (MTTD).
   - Generates an executive audit report with full confusion matrix and detection evidence.
4. Click **📄 Export Report (.md)** or **🌐 View HTML Report** to view or save the formal audit document.
5. Click **🔄 Reset Session** to cleanly flush session state and return metrics to uninitialized `N/A` status.

### Option B: Via the REST API
```bash
# 1. Run the master demonstration suite (processes 50 calibrated events)
curl -X POST http://127.0.0.1:8000/api/demo/run

# 2. Retrieve generated demonstration report (Markdown, HTML, or JSON)
curl http://127.0.0.1:8000/api/demo/report?format=markdown
curl http://127.0.0.1:8000/api/demo/report?format=html

# 3. Query calculated honest metrics
curl http://127.0.0.1:8000/api/metrics

# 4. Reset demonstration session safely
curl -X POST http://127.0.0.1:8000/api/demo/reset

# 5. Run deterministic detection validation suite (13 scenarios)
curl -X POST http://127.0.0.1:8000/api/detection-tests/run

# 6. Trigger an individual attack scenario
curl -X POST http://127.0.0.1:8000/api/simulate \
  -H "Content-Type: application/json" \
  -d '{"scenario": "brute_force", "num_failures": 7}'
```

### Option C: Via Endpoint Collector Agent (Windows / Linux)
```bash
# Stream live process, network, and Windows Sysmon telemetry from host
python agent/collector.py --server http://127.0.0.1:8000 --interval 3.0

# Optional flags:
#   --batch-size 100      (Events per batch, max 500)
#   --no-sysmon           (Disable Sysmon monitoring; psutil-only)
#   --checkpoint-dir DIR  (Custom persistent checkpoint location)
#   --once                (Send a single batch and exit)
```

---

## 🪟 Microsoft Windows Sysmon Integration

The lab includes a dedicated native endpoint telemetry integration for **Microsoft Windows Sysmon** (v15.22+) on Windows 11. The collector reads events directly from the Windows Event Log channel `Microsoft-Windows-Sysmon/Operational`, normalizes them into the unified `LogEvent` schema under `LogType.WINDOWS_SYSMON`, and streams them to the real-time detection engine.

### 1. Collected Sysmon Event Types

| Event ID | Sysmon Event Name | Normalized Event ID | Description & Extracted Fields |
| :--- | :--- | :--- | :--- |
| **1** | Process Create | `SYSMON_PROCESS_CREATE` | Process execution, `Image`, `CommandLine`, `ParentImage`, `ParentProcessId`, `User`, `ProcessGuid`, `Hashes` |
| **3** | Network Connection | `SYSMON_NETWORK_CONNECT` | Outbound/inbound sockets, `SourceIp`, `SourcePort`, `DestinationIp`, `DestinationPort`, `Protocol`, `Image` |
| **5** | Process Terminate | `SYSMON_PROCESS_TERMINATE` | Process termination lifecycle, `Image`, `ProcessId`, `User`, termination timestamp |
| **22** | DNS Query | `SYSMON_DNS_QUERY` | Domain name resolutions, `QueryName`, `QueryStatus`, `QueryResults`, initiating `Image`, `ProcessId` |

---

### 2. Sysmon Installation & Configuration

Sysmon runs as a background Windows service (`Sysmon64.exe`) and device driver to monitor system activity:

1. **Download Sysmon**:
   Download Microsoft Sysmon from the official [Microsoft Sysinternals Suite](https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon).
   Default executable location: `C:\Tools\Sysmon\Sysmon64.exe`.

2. **Prepare Configuration (`C:\Tools\Sysmon\sysmon-config.xml`)**:
   Ensure Event IDs 1, 3, 5, and 22 are enabled in the XML configuration schema:
   ```xml
   <Sysmon schemaversion="4.91">
     <EventFiltering>
       <!-- Include all ProcessCreate, ProcessTerminate, NetworkConnect, and DnsQuery -->
       <ProcessCreate onmatch="exclude" />
       <ProcessTerminate onmatch="exclude" />
       <NetworkConnect onmatch="exclude" />
       <DnsQuery onmatch="exclude" />
     </EventFiltering>
   </Sysmon>
   ```

3. **Install & Start Service (Elevated Command Prompt or PowerShell)**:
   ```powershell
   # Install with configuration
   C:\Tools\Sysmon\Sysmon64.exe -i C:\Tools\Sysmon\sysmon-config.xml -accepteula

   # Verify Sysmon service is RUNNING
   Get-Service -Name "Sysmon64", "Sysmon"
   ```

---

### 3. Required Windows Permissions & Security Channel Access (DACL)

Windows Event Log channels containing security audit data enforce strict Discretionary Access Control Lists (DACL). Inspecting the channel configuration:
```powershell
wevtutil gl "Microsoft-Windows-Sysmon/Operational"
```
reveals the channel DACL:
`O:BAG:SYD:(A;;0xf0007;;;SY)(A;;0x7;;;BA)(A;;0x1;;;BO)(A;;0x1;;;SO)(A;;0x1;;;S-1-5-32-573)`

* `SY`: `NT AUTHORITY\SYSTEM` (Full Control)
* `BA`: `Builtin\Administrators` (Read/Clear)
* `S-1-5-32-573`: `Builtin\Event Log Readers` (Read-Only)

#### Granting Read Permissions
To collect live Sysmon telemetry, you must run the agent with either:
1. **Administrator Privileges**: Open PowerShell / Terminal as **Run as Administrator**, then start `python agent/collector.py`.
2. **Event Log Readers Group**: Add your non-elevated user account to the local `Event Log Readers` security group:
   ```powershell
   # Run in an elevated PowerShell session once:
   net localgroup "Event Log Readers" $env:USERNAME /add
   ```
   *(Log out and back in for the security token group change to take effect).*

> ⚠️ **Graceful Non-Elevated Degradation**: If the agent is run by an unprivileged user without access, the reader will **not crash**. It logs a clear notice instructing the user to elevate or join `Event Log Readers`, safely suppresses repeated access errors, and continues streaming standard `psutil` process and socket telemetry.

---

### 4. Agent Startup & Verification

1. **Start the SOC Detection Engine Server**:
   ```bash
   python web/server.py
   # Or with automatic reload:
   python setup_and_run.py
   ```
   The engine web console is available at `http://127.0.0.1:8000`.

2. **Start the Endpoint Collector Agent (in an Elevated PowerShell)**:
   ```powershell
   python agent/collector.py --server http://127.0.0.1:8000 --interval 3.0
   ```
   The banner displays:
   ```
   ======================================================================
     🛡️  AUTONOMOUS ENDPOINT TELEMETRY AGENT
     Agent ID   : agent-win-lab-01-xxxxxx
     Host Device: WIN-LAB-01 (Windows 11)
     Specs      : 12 Cores | 32.0 GB RAM | IP: 192.168.1.150
     Sysmon     : ENABLED (Channel: Microsoft-Windows-Sysmon/Operational | Checkpoint: 10420)
     Target SOC : http://127.0.0.1:8000/api/v1/ingest
     Batch Size : 100 (Max limit: 500)
     Interval   : 3.0s (Continuous Live Streaming)
   ======================================================================
   ```

3. **Verify Local Sysmon Events in Windows**:
   ```powershell
   # Confirm Sysmon is generating events in Windows Event Viewer:
   Get-WinEvent -LogName "Microsoft-Windows-Sysmon/Operational" -MaxEvents 5 | Format-Table TimeCreated, Id, Message -Wrap
   ```

4. **Verify Ingestion in SOC Console**:
   * Navigate to `http://127.0.0.1:8000` in your browser.
   * View **Live Telemetry Stream**: Sysmon events appear with distinct cyan **`SYSMON EID 1`**, **`SYSMON EID 3`**, **`SYSMON EID 5`**, and **`SYSMON EID 22`** badges.
   * Query the Agent Status API endpoint:
     ```bash
     curl http://127.0.0.1:8000/api/v1/agent/status
     ```

---

### 5. Persistent Checkpointing & Deduplication Architecture

To prevent duplicate ingestion and avoid missing telemetry after restarts, `agent/sysmon_reader.py` implements an atomic persistent checkpointing state machine:

1. **Persistent Location Outside Git**:
   Checkpoints are saved outside the repository in the host's application data directory:
   `%LOCALAPPDATA%\soc_telemetry_lab\checkpoints\sysmon_Microsoft-Windows-Sysmon_Operational_<hostname>_checkpoint.json`
2. **Two-Phase Commit Protocol**:
   * Events are read where `EventRecordID > checkpoint.last_record_id` in chronological order.
   * The reader tracks `pending_record_id = max(record_ids)`.
   * **Crucial Invariant**: The checkpoint is **never** advanced on disk before the HTTP request to `POST /api/v1/ingest` returns `HTTP 200` with `status: success`.
   * If the SOC server is unreachable or fails, the batch is held in `agent.retry_buffer` and retried without advancing the checkpoint.
3. **Atomic File Write Strategy**:
   Checkpoints are written to a unique `.tmp` file in the destination folder, flushed to disk, and replaced using `os.replace` (atomic file swap on NTFS). This prevents file corruption if the agent process terminates abruptly.
4. **Log Clearing & Reset Detection**:
   If an administrator or attacker clears the Sysmon event log (`wevtutil cl Microsoft-Windows-Sysmon/Operational`), the channel's `EventRecordID` restarts from 1. The reader detects that the channel's newest record ID is strictly less than the stored checkpoint, logs an audit warning, and automatically resets the checkpoint to 0 to resume ingesting new events without stalling.
5. **Deduplication Buffer**:
   An in-memory sliding window deque (`maxlen=10000`) deduplicates identical record IDs, preventing replay loops.

---

### 6. Windows-Specific SIGMA Detection Rules

Five dedicated Windows detection rules in SIGMA YAML format are loaded from `rules/`:

1. **`RULE-WIN-001` — Suspicious PowerShell Encoded Command Execution** (`T1059.001` | High)
   * Selection: Sysmon Event ID 1 (`SYSMON_PROCESS_CREATE`).
   * Condition: PowerShell process (`powershell.exe`, `pwsh.exe`) executing with base64 encoding switches (`-EncodedCommand`, `-enc`, `/enc`).
2. **`RULE-WIN-002` — Suspicious Script Interpreter & LOLBin Execution** (`T1218` | High)
   * Selection: Sysmon Event ID 1 (`SYSMON_PROCESS_CREATE`).
   * Condition: Script hosts and binaries (`wscript.exe`, `cscript.exe`, `mshta.exe`, `certutil.exe`, `rundll32.exe`) executing external protocols (`javascript:`, `vbscript:`, `http://`, `https://`, `-urlcache`).
3. **`RULE-WIN-003` — Suspicious Outbound Network Connection by Script Interpreter** (`T1071.001` | High)
   * Selection: Sysmon Event ID 3 (`SYSMON_NETWORK_CONNECT`).
   * Condition: Shells or interpreters initiating outbound sockets to uncommon C2 ports (`1337`, `4444`, `5555`, `6666`, `7070`, `8888`, `9001`, `9999`).
4. **`RULE-WIN-004` — Suspicious DNS Query for C2 or Tunneling Infrastructure** (`T1071.004` | Medium)
   * Selection: Sysmon Event ID 22 (`SYSMON_DNS_QUERY`).
   * Condition: Lookup queries directed at dynamic DNS providers, out-of-band testing collars, or staging domains (`.duckdns.org`, `.ngrok.io`, `.localtunnel.me`, `burpcollaborator.net`, `interactsh.com`, `oastify.com`, `pastebin.com`).
5. **`RULE-WIN-005` — Critical Security Defense Process Termination** (`T1562.001` | Critical)
   * Selection: Sysmon Event ID 5 (`SYSMON_PROCESS_TERMINATE`).
   * Condition: Unexpected termination of core defensive processes (`sysmon.exe`, `sysmon64.exe`, `msmpeng.exe`, `nissrv.exe`, `csagent.exe`).

---

### 7. Troubleshooting Missing Sysmon Events

| Symptom | Root Cause | Solution |
| :--- | :--- | :--- |
| `[SysmonReader] Access denied` | Non-elevated console without read permissions | Launch terminal as **Administrator** or add user account to `Event Log Readers` group. |
| `[SysmonReader] Channel not found` | Microsoft Sysmon is not installed or enabled | Verify `Get-Service Sysmon64` is Running. Run `Sysmon64.exe -i sysmon-config.xml`. |
| Zero events ingested | Event filtering excludes all activity or no new events | Verify `sysmon-config.xml` has `<ProcessCreate onmatch="exclude"/>`. Generate activity (e.g. open `cmd.exe`). |
| Server reports `Connection refused` | SOC backend is not running | Start backend with `python web/server.py` before launching agent. |
| Checkpoint does not advance | SOC API rejected batch or network timeout | Inspect `web/server.py` terminal logs for validation errors. Checkpoint advances only on HTTP 200. |

---

### 8. Implementation Limitations & Security Scope

* **Transport Encryption Notice**: By default, the collector agent transmits JSON batches to `http://127.0.0.1:8000/api/v1/ingest` over unencrypted HTTP for local lab demonstration. Telemetry is **not encrypted in transit** unless an external TLS terminating reverse proxy (HTTPS) is configured.
* **Separation of Telemetry Scopes**:
  * **Synthetic Validation (`telemetry_source="simulated"`)**: Used in the deterministic test runner to validate ground-truth confusion matrix metrics (TP, FP, FN, TN).
  * **Live Windows Telemetry (`telemetry_source="live"`)**: Genuine endpoint events from Sysmon and psutil. Unlabeled by default (`ground_truth=None`) to preserve forensic authenticity.
  * **Ground-Truth Labeled Data**: Only applied during reproducible test benchmarks; ordinary live events are never artificially assigned attack ground-truth labels.
* **Lab Scope**: The detection rules operate as deterministic SIGMA pattern matchers over real-time events. They do not constitute an enterprise EDR with heuristic behavioral ML, kernel driver hooks, or memory introspection.

---

## 🧪 Detection Engineering Standards

- **Rule schema, engine limits, and metric definitions:** [docs/DETECTION_ENGINEERING.md](docs/DETECTION_ENGINEERING.md)
- **Rule version history:** [rules/CHANGELOG.md](rules/CHANGELOG.md)
- **Automated checks:** CI runs `ruff` and the full `pytest` suite on every push (Python 3.10 and 3.12). Schema regression tests in `tests/test_rules_schema.py` check every rule for unique IDs, required fields, valid severity and status, ATT&CK ID format, and remediation.
- **Contributing:** [CONTRIBUTING.md](CONTRIBUTING.md) · **Security reports:** [SECURITY.md](SECURITY.md)

---

## 🔒 Security Review & Data Handling

1. **Input Validation & Payload Size Limits**:
   - `/api/v1/ingest`: Enforces maximum batch limit of 500 events per request.
   - `/api/v1/client-device/telemetry`: Enforces limit of 100 events per request.
   - `/api/v1/burp/ingest`: Enforces 2MB maximum payload size with DTD entity resolution disabled (`resolve_entities=False`) to prevent XML External Entity (XXE) expansion attacks.
   - `/api/simulate`: Clamped to `num_failures <= 100` to prevent resource exhaustion.
   - `/api/alerts/{id}/triage`: Notes constrained to 2,000 characters.

2. **Authentication Notice**:
   - The API endpoints currently operate unauthenticated to support local demonstration and student lab use.
   - **Production Requirement**: For enterprise or multi-tenant deployments, endpoints must be placed behind a reverse proxy (e.g., Nginx, Envoy) with TLS encryption, API key verification, and OAuth2/OIDC authentication.

3. **Data Isolation**:
   - Ingested events, alerts, and metrics are stored in process memory. Multi-user concurrent sessions share the same lab state.

4. **Secrets and Credentials**:
   - Zero hardcoded credentials, secret keys, or real production access tokens exist in the repository.

---

## ☁️ Vercel Serverless Deployment & Architecture Note

The project includes an ASGI entrypoint at `api/index.py` configured via `vercel.json` for one-click deployment:

1. Import repository on [vercel.com](https://vercel.com).
2. Framework Preset: **Other**, Root Directory: `./`.
3. Deploy.

> ⚠️ **Serverless Architecture Limitations**:
> * **Ephemeral State**: Vercel executes serverless Python functions in ephemeral Lambda environments. In-memory state (alerts, ingested devices, log buffers) does not persist across cold starts.
> * **WebSockets**: Real-time WebSockets are not supported by Vercel Serverless Python functions. The web client gracefully falls back to periodic REST polling (`fetchMetrics`, `fetchInitialData`).
> * **Background Streams**: Continuous background threads are disabled when `os.environ.get("VERCEL")` is detected to prevent execution timeouts.
> * **Recommendation**: For persistent monitoring, long-running agent streaming, and live WebSockets, deploy via **Docker Compose** (`docker-compose up`) or on a persistent VPS.

---

## 📡 REST API Reference

| Endpoint | Method | Payload Limit | Description |
| :--- | :--- | :--- | :--- |
| `GET /` | `GET` | &mdash; | 3-Workflow SOC Workstation UI |
| `POST /api/demo/run` | `POST` | &mdash; | Run 1-Click Master Demonstration (50 calibrated events, 8 scenarios) |
| `POST /api/demo/reset` | `POST` | &mdash; | Reset demo session, flush detection engine state & clear metrics |
| `GET /api/demo/report` | `GET` | &mdash; | Export formal Demo Audit Report (`?format=markdown`, `html`, `json`) |
| `POST /api/detection-tests/run` | `POST` | &mdash; | Executes 13-scenario deterministic detection validation suite |
| `POST /api/simulate` | `POST` | `failures <= 100` | Trigger specific attack simulation scenario |
| `GET /api/telemetry` | `GET` | `limit <= 200` | Fetch recent normalized telemetry stream |
| `GET /api/alerts` | `GET` | `limit <= 200` | Fetch generated detection alerts |
| `POST /api/alerts/{alert_id}/triage` | `POST` | `note <= 2000c` | Update alert triage state (`NEW`, `INVESTIGATING`, `CLOSED`) |
| `POST /api/alerts/{alert_id}/tune` | `POST` | &mdash; | Tune detection rule parameters for an alert |
| `GET /api/metrics` | `GET` | &mdash; | Retrieve live honest SOC KPIs (Precision, Recall, FPR, MTTD) |
| `POST /api/alerts/clear` | `POST` | &mdash; | Clear alert queue, reset metrics engine, and flush logs |
| `GET /api/rules` | `GET` | &mdash; | Retrieve list of all loaded SIGMA rules |
| `POST /api/rules/reload` | `POST` | &mdash; | Hot-reload all SIGMA YAML rules from disk dynamically |
| `GET /api/rules/{rule_id}/export` | `GET` | &mdash; | Export SIGMA rule to **Splunk SPL** & **Elastic KQL** |
| `GET /api/mitre/navigator` | `GET` | &mdash; | Download MITRE ATT&CK Navigator Layer JSON |
| `GET /api/v1/devices` | `GET` | &mdash; | List actively monitored endpoints and browser clients |
| `POST /api/v1/client-device/register` | `POST` | Bounded model | Register connected browser endpoint with specs |
| `POST /api/v1/client-device/telemetry` | `POST` | Max 100 events | Ingest real-time browser client telemetry |
| `POST /api/v1/ingest` | `POST` | Max 500 events | Ingest telemetry batch from remote endpoint agent |
| `GET /api/v1/agent/status` | `GET` | &mdash; | Query agent heartbeat status and total ingested counts |
| `GET /api/v1/pcap/export/{alert_id}` | `GET` | &mdash; | Download genuine binary Wireshark `.pcap` capture file |
| `GET /api/v1/burp/export/{alert_id}` | `GET` | &mdash; | Export Burp Suite Repeater request & cURL command |
| `POST /api/v1/burp/ingest` | `POST` | Max 2MB XML | Ingest Burp Suite XML proxy logs (XXE-safe) |
| `GET /api/v1/alerts/{alert_id}/report` | `GET` | &mdash; | Generate formal Forensic Incident Report JSON |

---

## 📁 Repository Structure

```
.
├── setup_and_run.py        # Automated Local Launcher (Hot Reload enabled)
├── bridge.py               # Live Endpoint Telemetry Bridge & CLI Forwarder
├── api/                    # Vercel Serverless Function & Cloud Entrypoint
│   ├── index.py            # ASGI Application Entrypoint
│   └── requirements.txt    # Serverless Dependencies
├── agent/                  # Endpoint Collector Agent (psutil host telemetry & Sysmon)
│   ├── collector.py        # Process, network, and Sysmon batch telemetry collector
│   ├── remote_probe.py     # Remote heartbeat probe
│   └── sysmon_reader.py    # Windows Sysmon event reader & atomic checkpoint manager
├── engine/                 # Core Detection & Analytics Engine
│   ├── alert_manager.py    # Alert lifecycle, state tracking, and tuning
│   ├── burp_integrator.py  # Burp Suite XML parser (XXE-safe) & HTTP exporter
│   ├── detection_engine.py # Main SIGMA event matching & window correlation
│   ├── detection_validator.py # Deterministic validation test suite (13 scenarios)
│   ├── exporter.py         # Splunk SPL, Elastic KQL, & MITRE Navigator exporters
│   ├── metrics.py          # Rigorous SOC metric calculation engine
│   ├── pcap_analyzer.py    # Genuine binary Wireshark .pcap generator
│   ├── report_generator.py # Demonstration audit report generator (MD, HTML, JSON)
│   └── rule_parser.py      # Extended SIGMA YAML rule parser & conditions evaluator
├── generator/              # Attack Simulation & Telemetry Generator
│   ├── attack_simulators.py# Scenario-based payload generators with ground truth
│   ├── log_generator.py    # Background telemetry stream generator
│   └── models.py           # Pydantic data models & telemetry enums (LogType.WINDOWS_SYSMON)
├── rules/                  # SIGMA Detection Rules (16 YAML rules: 11 Linux + 5 Windows)
├── docs/                   # Incident Case Studies & Architectural Guides
│   └── INCIDENT_CASE_STUDY.md
├── tests/                  # Automated Test Suite (55 test cases)
│   ├── test_demo_workflow.py # 1-Click Master demonstration, reports, and reset
│   ├── test_engine.py      # Detection rules and sliding windows
│   ├── test_integrations.py# PCAP generation & Burp XML parsing
│   ├── test_live_ingest.py # Agent ingestion & device acquisition
│   ├── test_metrics.py     # Zero denominators, honest math, validator API
│   └── test_sysmon_integration.py # Sysmon XML parsing, checkpoints, and Windows rules
├── web/                    # SOC Web Application (FastAPI + WebSocket UI)
│   ├── index.html          # Accessible 3-workflow workstation interface
│   ├── css/style.css       # Responsive styling, source tags, validation card
│   ├── js/app.js           # Workflow controller, search/filter, validator runner
│   └── server.py           # FastAPI application server & REST endpoints
├── vercel.json             # Vercel Cloud Serverless Deployment Configuration
├── Dockerfile              # Container Dockerfile
├── docker-compose.yml      # Container Orchestration
├── requirements.txt        # Python Dependencies
└── pyproject.toml          # Project Metadata & Packaging
```

---

## 📜 License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.
