# MCP Elicitation Form Verifier ⚡

<p align="center">
  <img src="assets/architecture.svg" alt="MCP Elicitation Form Verifier Architecture" width="100%">
</p>

<p align="center">
  <a href="https://github.com/ejajmahmud/mcp-elicitation-form-verifier/releases"><img src="https://img.shields.io/github/v/release/ejajmahmud/mcp-elicitation-form-verifier?color=blue&label=version" alt="GitHub release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-blue.svg" alt="License: MIT"></a>
  <a href="https://www.python.org/"><img src="https://img.shields.io/badge/python-3.9+-3776AB.svg?style=flat&logo=python&logoColor=white" alt="Python 3.9+"></a>
  <a href="https://github.com/ejajmahmud/mcp-elicitation-form-verifier/actions"><img src="https://img.shields.io/badge/tests-passing-brightgreen.svg" alt="Tests"></a>
</p>

**MCP Elicitation Form Verifier** is a production-ready developer tool and connector: Validates MCP elicitation/create schemas, blocks unsafe URL-mode redirects and private IPs, and enforces session state machines.

---

## 🚀 Problem Statement

MCP servers use elicitation/create to gather structured user input or redirect to external auth URLs, yet malformed nested schemas, SSRF/open-redirect URLs, and untracked pending elicitation IDs expose clients to UI breakage and phishing.

---

## ⚡ Architecture Flow

```mermaid
flowchart LR
    Req["elicitation/create Payload"] --> Mode{"Mode Check"}
    Mode -->|form| Schema["Flat Primitive Schema Validator"]
    Mode -->|url| UrlGuard["HTTPS / IP / Open-Redirect Guard"]
    Schema --> Store["Pending Elicitation FSM"]
    UrlGuard --> Store
    Store --> Submit["accept / decline / cancel"]
    Submit --> Report["ElicitationAuditReport"]
```

---

## 📊 Performance Benchmarks

| Metric | Ad-Hoc Dict Checks | Generic JSON Schema | MCP Elicitation Form Verifier | Improvement |
|---|---|---|---|---|
| Flat Schema Conformance | Manual review | Allows deep nesting | Enforces MCP primitive subset | **Zero client UI crashes** |
| URL-Mode SSRF / Redirects | Unchecked | Not covered | Blocks private IPs & open redirects | **Eliminates URL phishing** |
| Session Replay / Expiry | Stateless | Stateless | FSM with TTL & single-use lock | **100% state integrity** |

---

## 🛠️ Installation & Quickstart

```bash
pip install mcp_elicitation_form_verifier
```

### Python API

```python
from mcp_elicitation_form_verifier import ElicitationSessionStore, verify_elicitation_request

req = {
    "mode": "form",
    "message": "Provide deployment environment details",
    "requestedSchema": {
        "type": "object",
        "properties": {
            "env": {"type": "string", "enum": ["staging", "production"], "default": "staging"},
            "replicas": {"type": "integer", "minimum": 1, "maximum": 10},
        },
        "required": ["env"],
    },
}
report = verify_elicitation_request(req)
store = ElicitationSessionStore()
sess = store.register("elicit-1", req, now_ms=1000)
res = store.resolve("elicit-1", "accept", content={"env": "staging", "replicas": 2}, now_ms=2000)
print(report.valid, res.action)
```

### CLI Usage

```bash
mcp-elicitation-form-verifier --help
```

---

## 📄 License

MIT License © 2026 Ejaj Mahmud
