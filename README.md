# VulnFix AI

> **Autonomous Multi-Cloud Vulnerability Remediation Agent**
> 
> Detects CVEs across AWS and GCP VMs, plans safe remediations with an AI agent, enforces a policy engine, auto-applies approved fixes, verifies results, and rolls back on failure.

---

## Architecture

```
AWS EC2 ─────┐
             │
GCP VM ──────┼──► Scanner ─► AI Agent ─► Safety Engine
             │                       │
Other VM ────┘                       ▼
                              Remediation Plan
                                     │
                         ┌───────────┴───────────┐
                         ▼                       ▼
                    Auto Fix                Approval
                         │
                         ▼
                 Verify → Report
                    │
                  Failed
                    │
                  Rollback
```

---

## Project Status

| Phase | Description | Status |
|-------|-------------|--------|
| 1 | Local Foundation | ✅ Complete |
| 2 | Cloud Test VMs (AWS + GCP) | 🔜 Next |
| 3 | Real Trivy Scanner | ⏳ Pending |
| 4 | Deterministic Remediation Engine | ⏳ Pending |
| 5 | Cloud Adapters (boto3 / GCP SDK) | ⏳ Pending |
| 6 | AI Agent (LLM integration) | ⏳ Pending |
| 7 | Safety / Policy Engine | ⏳ Pending |
| 8 | Verification + Rollback | ⏳ Pending |
| 9 | FastAPI Dashboard | ⏳ Pending |
| 10 | Autonomous Scheduled Loop | ⏳ Pending |

---

## Quick Start

### Prerequisites
- Python 3.11+
- Git

### Setup

```powershell
# Clone the repo
git clone <repo-url>
cd vulnfix-ai

# Create and activate virtual environment
python -m venv venv
.\venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy environment template
cp .env.example .env
# Edit .env with your credentials (AWS, GCP, etc.)
```

### Run

```powershell
# Show system info and registered VMs
python app/main.py

# Run vulnerability scan (rich table output)
python app/main.py scan

# Run scan and build remediation plans
python app/main.py analyze

# Machine-readable JSON output
python app/main.py scan --format json
```

### Test

```powershell
pytest tests/ -v
pytest tests/ -v --cov=app --cov-report=term-missing
```

---

## Project Structure

```
vulnfix-ai/
│
├── app/
│   ├── agent/
│   │   ├── agent.py          # Orchestrator (Observe→Plan→Execute loop)
│   │   ├── planner.py        # Remediation plan builder
│   │   └── validator.py      # Safety / policy engine
│   │
│   ├── scanners/
│   │   └── trivy_scanner.py  # Trivy wrapper (stub → real in Phase 3)
│   │
│   ├── cloud/
│   │   ├── base.py           # CloudProvider ABC
│   │   ├── aws.py            # AWS adapter (boto3 in Phase 5)
│   │   └── gcp.py            # GCP adapter (google-cloud in Phase 5)
│   │
│   ├── remediation/
│   │   ├── patcher.py        # Applies approved fixes
│   │   ├── verifier.py       # Post-fix verification + re-scan
│   │   └── rollback.py       # Snapshot restoration on failure
│   │
│   ├── models/
│   │   └── vulnerability.py  # Pydantic data models (canonical schema)
│   │
│   └── main.py               # CLI entrypoint
│
├── tests/
│   └── test_models.py        # Unit tests
│
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## Normalized Vulnerability Schema

Every scanner adapter produces this format:

```json
{
  "cloud": "aws",
  "vm_id": "i-0abc123def456",
  "os": "ubuntu",
  "cve": "CVE-2023-38408",
  "package": "openssh-client",
  "installed_version": "1:8.9p1-3ubuntu0.3",
  "fixed_version": "1:8.9p1-3ubuntu0.4",
  "severity": "CRITICAL",
  "cvss_score": 9.8,
  "description": "Remote code execution via ssh-agent PKCS#11 provider"
}
```

---

## Policy Engine

The safety engine enforces these rules before **any** command executes:

| Action | Policy |
|--------|--------|
| `PACKAGE_UPDATE` | ✅ Auto-approved |
| `SERVICE_RESTART` | ⚠ Requires approval |
| `VM_REBOOT` | ⚠ Requires approval |
| `CONFIG_CHANGE` | ⚠ Requires approval |
| `FIREWALL_MODIFY` | ❌ Blocked |
| `USER_MODIFY` | ❌ Blocked |
| `SHELL_EXEC` | ❌ Blocked |
| Unknown action | ❌ Blocked (fail-safe) |

---

## Security Notes

- **Never commit `.env`** — it's in `.gitignore`
- Cloud adapters use **least-privilege IAM roles** — no root/admin credentials
- The LLM (Phase 6) **never receives raw shell execution** — all actions route through the policy engine
- Every fix is preceded by a **snapshot/backup**
- Failed remediations trigger **automatic rollback**

---

## License

MIT
