# ACHF - Automated Configuration Hardening Framework

## SSH Security Hardening via LLM + MCP

A comprehensive framework that automatically detects, remediates, validates, and documents SSH configuration vulnerabilities using LLM-assisted reasoning, MCP (Model Context Protocol) integration, and structured audit logging.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                      INPUT LAYER                            │
│  ┌──────────────┐ ┌──────────────┐ ┌────────────────────┐  │
│  │ SSH Analyzer  │ │Config Scanner│ │Permission Analyzer │  │
│  │  (bash 40%)   │ │  (bash 40%)  │ │    (bash 40%)      │  │
│  └──────────────┘ └──────────────┘ └────────────────────┘  │
├─────────────────────────────────────────────────────────────┤
│                    ANALYSIS LAYER                           │
│  ┌──────────────┐ ┌──────────────────────────────────────┐ │
│  │ Rule Engine   │ │ Anomaly Detector (Python + LLM)     │ │
│  └──────────────┘ └──────────────────────────────────────┘ │
├─────────────────────────────────────────────────────────────┤
│                 PATCH GENERATION LAYER                      │
│  ┌──────────────┐ ┌──────────────┐ ┌────────────────────┐ │
│  │LLM Generator │ │Safety Filter │ │Multi-Agent Valid.  │ │
│  └──────────────┘ └──────────────┘ └────────────────────┘ │
├─────────────────────────────────────────────────────────────┤
│                   VALIDATION LAYER                          │
│  ┌──────────────────────┐ ┌────────────────────────────┐  │
│  │ Sandbox Testing (WSL)│ │ Compliance Checker         │  │
│  └──────────────────────┘ └────────────────────────────┘  │
├─────────────────────────────────────────────────────────────┤
│                 COMMIT & AUDIT LAYER                        │
│  ┌──────────────┐ ┌──────────────────────────────────────┐ │
│  │Git Repository│ │ JSON Audit Logs (file-based)        │ │
│  └──────────────┘ └──────────────────────────────────────┘ │
├─────────────────────────────────────────────────────────────┤
│                    MCP SERVER LAYER                         │
│  ┌──────────────────────────────────────────────────────┐  │
│  │ FastMCP Server - Tools for all ACHF operations       │  │
│  └──────────────────────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────┘
```

## Requirements

- **WSL** (Windows Subsystem for Linux) or native Linux
- **Python 3.10+**
- **OpenSSH** (for SSH config analysis)
- **Git** (for version control of configs)
- **Anthropic API key** (for LLM integration)

## Quick Setup

```bash
# 1. Clone and enter project
cd achf

# 2. Run setup (installs dependencies, initializes git repo)
chmod +x setup.sh
./setup.sh

# 3. Set your API key
export ANTHROPIC_API_KEY="your-key-here"

# 4. Run the full hardening pipeline
./run.sh

# 5. Start MCP server (for LLM tool integration)
python mcp_server/server.py
```

## Project Structure

```
achf/
├── setup.sh                  # One-click setup script
├── run.sh                    # Main pipeline runner
├── bash/                     # Bash scripts (~40% of project)
│   ├── ssh_analyzer.sh       # SSH configuration scanner
│   ├── permission_analyzer.sh # File permission checker
│   ├── config_scanner.sh     # System config scanner
│   ├── sandbox_validator.sh  # Sandbox test runner
│   ├── audit_logger.sh       # Audit log writer
│   └── git_commit.sh         # Git-based version control
├── core/                     # Python core logic
│   ├── rule_engine.py        # Rule-based vuln detection
│   ├── anomaly_detector.py   # LLM-powered anomaly detection
│   ├── patch_generator.py    # LLM-assisted patch generation
│   ├── safety_filter.py      # Prompt injection & safety filter
│   ├── compliance_checker.py # Policy compliance verification
│   └── report_generator.py   # Report generation
├── mcp_server/               # MCP Server
│   └── server.py             # FastMCP server with all tools
├── config/                   # Configuration files
│   ├── hardening_rules.json  # SSH hardening rules
│   └── baseline_policy.json  # Security baseline
├── data/                     # File-based storage (no DB)
│   ├── audit_logs/           # JSON audit logs
│   ├── patches/              # Generated patches
│   ├── snapshots/            # Config snapshots
│   └── reports/              # Generated reports
└── templates/                # Config templates
    └── sshd_config_secure    # Hardened SSH config template
```

## Components

### Bash Scripts (~40%)
- **ssh_analyzer.sh**: Scans sshd_config for weak parameters
- **permission_analyzer.sh**: Checks SSH key/config file permissions
- **config_scanner.sh**: System-wide config scanning
- **sandbox_validator.sh**: Validates patches in isolated environment
- **audit_logger.sh**: Writes structured JSON audit logs
- **git_commit.sh**: Commits config changes to local Git repo

### Python Core
- **rule_engine.py**: Evaluates configs against hardening rules
- **anomaly_detector.py**: Uses Anthropic API for intelligent analysis
- **patch_generator.py**: LLM-assisted remediation script generation
- **safety_filter.py**: Filters unsafe LLM outputs
- **compliance_checker.py**: Validates patches against baselines

### MCP Server
- Exposes all ACHF operations as MCP tools
- Enables LLM agents to scan, analyze, patch, and audit

## No Docker, No Database

- **Sandboxing**: Uses chroot/namespace isolation on WSL instead of Docker
- **Storage**: JSON files in data/ directory instead of PostgreSQL
- **Version Control**: Git for config history instead of database versioning
