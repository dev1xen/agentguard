# 🛡️ AgentGuard

**A security proxy and SOC dashboard that sits between AI agents and their tools.**

AgentGuard intercepts every tool call an LLM agent makes (file reads, file writes, emails, DB access), checks it against a policy, asks a human for approval when needed, and records everything in a tamper-evident audit log.

---

## ✨ Features

### 1. Policy-Gated Tool Calls
Every call goes through a single proxy endpoint (`POST /mcp/call`). Each call ends in one of these states: `ALLOWED`, `PENDING_APPROVAL`, or `BLOCKED`.

### 2. Preview, Approve, Commit
Risky actions (writes, outbound emails) are previewed first and executed only after a human approves them in the dashboard.

**TOCTOU Guard (`pre_state_hash`)**: Captures the target file/DB's SHA-256 hash at preview time and re-verifies it milliseconds before writing. If the file changed on disk in between, the commit is automatically aborted.

### 3. Workspace Jail, `.bak` Snapshots & One-Click Rollback
- All file and database paths are strictly jailed inside `sandbox_files/` to neutralize path traversal.
- The original file is automatically snapshotted into `sandbox_files/.backups/` before any approved write.
- `POST /rollback/{event_id}` (wired into the dashboard ledger) restores any file to its pre-edit state.

### 4. 120-Second Auto-Deny Watchdog
Every `PENDING_APPROVAL` action carries a strict 120-second TTL with a live countdown on the SOC dashboard. Unattended requests are automatically expired and marked `BLOCKED`.

### 5. DLP Firewall & Prompt-Injection Quarantine
- **Policy Engine** (`backend/policy.yaml`): enforces restricted filenames (`.env`, `secrets.json`) and an allowlist of outbound email domains.
- **DLP & Injection Detector** (`backend/detector.py`): blocks API key/secret exfiltration and quarantines indirect prompt injections inside read files before they reach the LLM context.

### 6. Tamper-Evident Audit Chain
All events are stored in `audit_chain.db` as a hash chain, so any edit to history is detectable.

---

## 🗂️ Project Structure

```
agentguard/
├── backend/
│   ├── main.py          # FastAPI proxy: /mcp/call, /rollback/{event_id}
│   ├── detector.py      # DLP + prompt-injection detection
│   └── policy.yaml      # Restricted files, allowed email domains
├── sandbox_files/       # Jailed workspace (app.db, inbox.json, report.txt, .backups/)
├── dashboard.html       # SOC dashboard (approvals, ledger, countdown, rollback)
├── demo_agent.py        # Scripted demo agent
├── gemini_agent.py      # Autonomous Gemini-powered agent routed via AgentGuard
├── seed_db.py           # Seeds the sandbox DB / sample data
└── README.md
```

---

## 🚀 Getting Started

### Prerequisites
- Python 3.10+
- A Gemini API key (for `gemini_agent.py`)

### Setup

```bash
git clone https://github.com/dev1xen/agentguard.git
cd agentguard

python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

pip install fastapi uvicorn requests pyyaml google-genai
```

### Configure your API key

```bash
# Windows (PowerShell)
$env:GEMINI_API_KEY = "your-key-here"

# macOS / Linux
export GEMINI_API_KEY="your-key-here"
```

> ⚠️ Never hard-code keys in source files. Use environment variables or a `.env` file that is listed in `.gitignore`.

### Run

```bash
# 1. Seed sample data
python seed_db.py

# 2. Start the AgentGuard proxy (port 8000)
uvicorn backend.main:app --port 8000

# 3. Open dashboard.html in your browser

# 4. Run an agent
python demo_agent.py
# or
python gemini_agent.py
```

---

## 🔌 API

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/mcp/call` | Agent tool call, e.g. `{"tool": "read_file", "args": {"path": "report.txt"}}` |
| POST | `/rollback/{event_id}` | Restore a file to its pre-edit state |

---

## 🧪 Demo Flow

1. The agent reads `report.txt`, which is allowed and scanned for injections.
2. The agent tries to email data, which goes to `PENDING_APPROVAL` and shows on the dashboard.
3. The human approves or denies, or the 120s watchdog auto-denies.
4. The agent tries to read `.env` or leak a key, which is `BLOCKED` by policy/DLP.
5. A bad write is undone with one click via Rollback.

---

## 🛠️ Tech Stack

Python · FastAPI · SQLite · Gemini API · Vanilla HTML/JS dashboard

---

## 📄 License

MIT. Add a `LICENSE` file if you want to open-source it.
