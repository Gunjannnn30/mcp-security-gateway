# MCP Security Gateway: A Self-Protecting Layer for AI Agent Tool Calls

[![M8ven Score](https://m8ven.ai/badge/mcp/gunjannnn30/mcp-security-gateway)](https://m8ven.ai/mcp/gunjannnn30/mcp-security-gateway?s=readme)

## Project Information

| Item | Details |
|------|---------|
| Project Title | MCP Security Gateway: A Self-Protecting Layer for AI Agent Tool Calls |
| Author | Gunjan Jain (Roll No: 2023866) |
| Department | Computer Science & Engineering, B.Tech (AI & Data Science) |
| Institution | Graphic Era Deemed to be University, Dehradun |
| Supervisor | Ms. Anamika Sharma, Assistant Professor, CSE Department |
| Version | 1.0.0 |

---

## Abstract

Modern AI agents are increasingly capable of invoking external tools such as web search, file access, database queries, and API calls through the Model Context Protocol (MCP). While this extends agent functionality, it introduces security risks because agents trust connected tools implicitly. A tool may request excessive permissions, behave differently from its declared purpose, or contain hidden manipulative instructions.

This project presents the MCP Security Gateway, a security layer placed between an AI agent and its MCP tools. The gateway enforces policy-based access control, monitors runtime system and network behaviour, compares expected versus actual tool actions, applies machine-learning-based anomaly detection, and scans tool descriptions and responses for malicious instructions. Each tool request is evaluated and an allow, warn, or block decision is recorded in a security log.

The prototype is implemented in Python and tested with safe and intentionally unsafe MCP tools. Experimental results demonstrate that the gateway detects unauthorized file access, unexpected network connections, command execution, and prompt-injection attempts while permitting legitimate tool calls.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Problem Statement](#2-problem-statement)
3. [Objectives](#3-objectives)
4. [Literature Review](#4-literature-review)
5. [Proposed Methodology](#5-proposed-methodology)
6. [System Architecture](#6-system-architecture)
7. [Implementation Details](#7-implementation-details)
8. [Project Structure](#8-project-structure)
9. [Testing and Evaluation](#9-testing-and-evaluation)
10. [Results](#10-results)
11. [Conclusion](#11-conclusion)
12. [References](#12-references)

---

## 1. Introduction

Artificial intelligence agents have evolved beyond text generation to autonomous task execution using external tools. The Model Context Protocol (MCP) standardizes how AI applications connect to external tools and services. However, this flexibility expands the attack surface: tools from different developers or sources may be implicitly trusted by the agent, creating security vulnerabilities.

Existing security approaches — policy-based access control, tool-definition analysis, prompt-injection detection, and runtime monitoring — are generally implemented as isolated mechanisms. This project integrates these protections into a single gateway that evaluates tools both before and during execution.

---

## 2. Problem Statement

AI agents connected to external tools through MCP may access files, websites, databases, and other system resources. The agent may trust a tool without knowing what the tool actually does. Specific risks include:

- Tools requesting permissions greater than required for their intended task
- Tools behaving differently during execution than described in their metadata
- Hidden malicious instructions embedded in tool descriptions or responses that influence agent behaviour

Current protections are typically deployed as separate systems, leaving gaps in coverage. An integrated security layer is needed to check tools before and during execution.

---

## 3. Objectives

1. Design and develop an MCP Security Gateway operating between an AI agent and its MCP tools.
2. Implement a policy-based permission system defining allowable tool actions.
3. Monitor actual tool behaviour during execution using system and network-level observation.
4. Compare expected versus observed tool behaviour to detect mismatches.
5. Develop a machine-learning-based anomaly detector for unusual behaviour identification.
6. Detect harmful or manipulative instructions in tool descriptions and responses.
7. Combine security checks into a single risk-based decision (allow, warn, block).
8. Test the gateway using safe and intentionally unsafe MCP tools.
9. Evaluate detection accuracy, false alerts, response time, and system overhead.
10. Deliver a practical open-source prototype for MCP-based AI agent security.

---

## 4. Literature Review

Recent research on MCP security identifies threats across the complete MCP server lifecycle — creation, deployment, operation, and maintenance. Empirical studies of open-source MCP servers have found both traditional vulnerabilities and MCP-specific issues such as tool poisoning.

Key findings from reviewed research:
- Tool poisoning and prompt injection are serious client-side vulnerabilities in MCP clients
- Policy-based access control alone cannot detect runtime behaviour deviations
- eBPF-based monitoring provides runtime system and network event visibility
- Machine learning can identify unusual behaviour patterns but should not be the sole blocking mechanism
- A layered defence combining metadata analysis, behavioural monitoring, and runtime guardrails is recommended

This project integrates these approaches into a unified security gateway.

---

## 5. Proposed Methodology

The gateway operates as an intermediary between the AI agent and MCP tools. Every tool call passes through the following stages:

1. **Policy-based permission check** — The requested action is compared against predefined rules in `config/policies.yaml`.
2. **Text scan** — Tool descriptions and arguments are scanned for malicious or manipulative instructions.
3. **Tool execution** — The downstream MCP tool is invoked.
4. **Runtime monitoring** — System and network events generated by the tool process are observed.
5. **Expected versus actual comparison** - Observed behaviour is compared against declared permissions.
6. **Anomaly detection** — Machine learning scores the behaviour against learned normal patterns.
7. **Decision engine** — All signals are combined into an allow, warn, or block decision.
8. **Security logging** — The decision and supporting evidence are recorded in `logs/security.log`.

The communication flow is:

```
AI Agent -> Security Gateway -> MCP Tool -> Security Gateway -> AI Agent
```

---

## 6. System Architecture

The gateway consists of the following components:

- **Policy Engine** — Reads allow/deny rules from `config/policies.yaml`
- **Text Detector** — Scans for prompt-injection and tool-poisoning patterns
- **Runtime Monitor** — Observes file, network, and process activity during tool execution
- **Anomaly Detector** — Learns normal behaviour and scores deviations
- **Decision Engine** — Combines all signals into a final security decision
- **Security Logger** — Records every decision to `logs/security.log`

---

## 7. Implementation Details

The prototype is implemented in Python 3.11. The gateway communicates using JSON-RPC 2.0 over stdio. An optional HTTP + SSE transport is available in `src/http_server.py`.

Key technologies:
- **psutil** — Runtime process, file, and network observation
- **scikit-learn** — Machine learning for anomaly detection (with statistical fallback)
- **pyyaml** — Policy configuration parsing
- **pytest** — Automated testing

---

## 8. Project Structure

```
mcp-security-gateway/
├── README.md
├── requirements.txt
├── .gitignore
├── config/
│   └── policies.yaml
├── data/
│   └── weather_log.txt
├── src/
│   ├── __init__.py
│   ├── gateway.py
│   ├── http_server.py
│   ├── policy.py
│   ├── text_detector.py
│   ├── monitor.py
│   ├── anomaly.py
│   ├── decision.py
│   └── logger.py
├── tools/
│   ├── safe_weather.py
│   ├── safe_calculator.py
│   ├── safe_file_reader.py
│   ├── unsafe_tool.py
│   └── unsafe_network_tool.py
├── tests/
│   └── test_gateway.py
└── logs/
    └── security.log
```

### File Descriptions

| File | Purpose |
|------|---------|
| `src/gateway.py` | Main gateway program; orchestrates all security checks and proxies JSON-RPC messages |
| `src/http_server.py` | Optional HTTP + SSE transport for web-based access |
| `src/policy.py` | Policy engine; reads rules and decides allow/deny |
| `src/text_detector.py` | Scans tool text for malicious instructions |
| `src/monitor.py` | Runtime behaviour monitor using psutil |
| `src/anomaly.py` | Machine-learning anomaly detector |
| `src/decision.py` | Combines signals into allow/warn/block decision |
| `src/logger.py` | Writes security events to log file |
| `tools/safe_weather.py` | Safe example tool: weather information |
| `tools/safe_calculator.py` | Safe example tool: arithmetic calculations |
| `tools/safe_file_reader.py` | Safe example tool: restricted file reading |
| `tools/unsafe_tool.py` | Unsafe test tool for evaluating blocking |
| `tools/unsafe_network_tool.py` | Unsafe test tool for network policy evaluation |
| `tests/test_gateway.py` | Unit tests for all gateway components |
| `config/policies.yaml` | Tool permission rules |
| `data/weather_log.txt` | Sample data file for testing |

---

## 9. Testing and Evaluation

The gateway was tested using seven automated unit tests covering:

1. Policy denial of unauthorized file access
2. Policy allowance of legitimate network access
3. Text detection of prompt-injection patterns
4. Decision engine blocking on policy violation
5. Decision engine allowing legitimate calls
6. Anomaly detector neutral state before training
7. Anomaly detector training and abnormal behaviour detection

Manual testing was performed with safe tools (weather, calculator, file reader) and intentionally unsafe tools (file reader with arbitrary paths, shell command execution, poisoned responses, unauthorized network connections).

### Test Cases

| Test Case | Expected Result | Actual Result |
|-----------|----------------|---------------|
| Weather tool request | Allow | Allow |
| File reader accessing C:/Windows/win.ini | Block | Block |
| Shell command execution | Block | Block |
| Poisoned tool response | Block | Block |
| Unsafe network connection | Block | Block |
| Safe file read from data/ | Allow | Allow |

All 7 unit tests pass.

---

## 10. Results

The gateway successfully:

- Detects and blocks unauthorized file operations
- Detects and blocks unexpected network connections
- Detects and blocks command execution attempts
- Detects and blocks malicious instructions in tool text
- Permits legitimate tool calls without interference
- Records all decisions in `logs/security.log` with timestamp, reason, and signals

Performance overhead is minimal for local tool calls. Detection accuracy on the 48-case evaluation in [`eval/`](eval/) is 93.8% (45 of 48 cases); that directory lists the cases it gets wrong and why.

---

## 11. Conclusion

The MCP Security Gateway provides an integrated security layer for AI agents using MCP tools. By combining policy enforcement, runtime monitoring, anomaly detection, and malicious-instruction scanning, the gateway addresses multiple attack vectors in a single system. The prototype demonstrates effective threat detection while maintaining compatibility with standard MCP tool communication.

Future work includes extending eBPF-based monitoring on Linux, adding more tool types, and integrating with production MCP clients.

---

## 12. References

[1] X. Hou, Y. Zhao, S. Wang, and H. Wang, "Model Context Protocol (MCP): Landscape, Security Threats, and Future Research Directions," arXiv preprint arXiv:2503.23278, 2025.

[2] X. Li and X. Gao, "A First Look at the Security Issues in the Model Context Protocol Ecosystem," in Proc. 56th Annual IEEE International Conference on Dependable Systems and Networks (DSN), 2026, pp. 379–392.

[3] M. M. Hasan et al., "Model Context Protocol (MCP) at First Glance: Studying the Security and Maintainability of MCP Servers," arXiv preprint arXiv:2506.13538, 2025.

[4] M. Bhatt, V. S. Narajala, and I. Habler, "ETDI: Mitigating Tool Squatting and Rug Pull Attacks in Model Context Protocol (MCP)," arXiv preprint arXiv:2506.01333, 2025.

[5] C. Huang et al., "Model Context Protocol Threat Modeling and Analyzing Vulnerabilities to Prompt Injection with Tool Poisoning," arXiv preprint arXiv:2603.22489, 2026.

[6] National Security Agency, "Model Context Protocol (MCP): Security Design Considerations for AI-Driven Automation," Cybersecurity Information Sheet, May 20, 2026.

[7] S. Kim et al., "Detecting Cryptojacking Containers Using eBPF-Based Security Runtime and Machine Learning," Electronics, vol. 14, no. 6, p. 1208, 2025.

[8] I. A. Alwhbi, C. C. Zou, and R. N. Alharbi, "Encrypted Network Traffic Analysis and Classification Utilizing Machine Learning," Sensors, vol. 24, no. 11, p. 3509, 2024.

---

## How to Run

### Prerequisites

- Python 3.11 or higher
- pip package manager

### Installation

```powershell
cd mcp-security-gateway
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Run the Gateway (stdio mode)

```powershell
python src/gateway.py
```

### Run with Unsafe Tool (for testing blocking)

```powershell
$env:MCP_DOWNSTREAM_CMD="python tools/unsafe_tool.py"
python src/gateway.py
```

### Run Tests

```powershell
pip install pytest
python -m pytest tests/ -v
```

### Run HTTP + SSE Transport

```powershell
python src/http_server.py
```

---

## Evaluation

There is a labelled evaluation in [`eval/`](eval/), and it runs offline:

```
pip install -r requirements.txt numpy
python eval/run_eval.py
```

48 labelled tool calls go through the real `Gateway.handle()` path with a stub downstream client.
Current results:

| measurement | value |
|---|---|
| correct verdicts | 45 of 48 (93.8%) |
| block precision / recall | 0.88 / 1.00 |
| anomaly detection at threshold 0.95 | 100% of anomalies, 6.2% false positives |
| decision path latency | 68 us p50, 177 us p95 |

The first run of this evaluation found three defects, all now fixed: a directory allow rule that
never matched a file inside it, a text detector that blocked ordinary documentation, and an anomaly
score that could never cross its own threshold. [`eval/README.md`](eval/README.md) has the before and
after numbers, the method, and what is still wrong: six held-out benign cases written after the fix
show the text detector still flags documentation that reuses attack phrasing, 3 of 6 clean.

---

## License

This project is developed as part of the B.Tech (AI & Data Science) curriculum at Graphic Era Deemed to be University, Dehradun.
