\# MyCyberSentinel



A multi-agent agentic security pipeline built with LangGraph. Five specialized

agents concurrently analyze logs and source code, retrieve relevant CVEs,

map findings to MITRE ATT\&CK techniques, and produce a prioritized incident

response plan — with cross-run persistence that escalates repeat offenders.



\## Architecture



```

&#x20;                    START

&#x20;                   /      \\

&#x20;        log\_monitor      vuln\_scanner     <- fan-out (independent sources)

&#x20;                   \\      /

&#x20;                 threat\_intel             <- fan-in (waits for both)

&#x20;                      |

&#x20;                 mitre\_mapper

&#x20;                      |

&#x20;              response\_planner

&#x20;                      |

&#x20;                     END

```



| Agent | What it does |

| ----- | ------------ |

| \*\*Log Monitor\*\* | Parses SSH/auth and firewall logs. Flags brute-force-then-success, privilege escalation, port scans, and data exfiltration using regex + thresholds. Persists every event to SQLite. |

| \*\*Vuln Scanner\*\* | Statically scans `requirements.txt`, `Dockerfile`, and source files for vulnerable dependencies, hardcoded secrets (with an entropy heuristic), and SQL injection patterns. |

| \*\*Threat Intel\*\* | TF-IDF retrieval over a CVE knowledge base. Cross-references each finding against real CVEs. Escalates findings involving known repeat-offender IPs. |

| \*\*MITRE Mapper\*\* | Hybrid matcher (TF-IDF + normalized exact-keyword) maps every finding to MITRE ATT\&CK technique IDs. |

| \*\*Response Planner\*\* | Synthesizes a prioritized action plan. Containment actions cite the ATT\&CK techniques they address. Repeat offenders trigger a "permanent block" recommendation and bump overall severity. |



\## What makes this different



\- \*\*Real fan-out/fan-in graph.\*\* Log Monitor and Vuln Scanner read independent

&#x20; data sources and run concurrently. Threat Intel waits for both before running.

\- \*\*Cross-run persistence.\*\* Every detected event is written to SQLite. Queries

&#x20; use `COUNT(DISTINCT run\_ts)` to detect IPs seen across multiple runs — a

&#x20; signal no single-run pipeline can produce.

\- \*\*Escalating response policy.\*\* Repeat-offender IPs trigger permanent-block

&#x20; recommendations, and the overall severity is bumped one level.

\- \*\*Hybrid MITRE matching.\*\* TF-IDF alone misses obvious matches when

&#x20; vocabulary differs (`privilege-escalation` vs `privilege escalation`). A

&#x20; normalized exact-keyword matcher catches those cases deterministically.

\- \*\*Entropy-based secret detection.\*\* Beyond regex, the scanner computes

&#x20; Shannon entropy per character to distinguish real high-entropy secrets from

&#x20; short dictionary words.



\## Running it



```bash

pip install -r requirements.txt

python main.py

```



Output: a report printed to stdout and saved to `incident\_report.md`.



\## Project structure



```

main.py                       CLI entry point

orchestrator.py               builds the LangGraph StateGraph

requirements.txt



agents/

&#x20; state.py                    shared AgentState (TypedDict with reducer)

&#x20; log\_monitor.py              agent 1 -- regex + thresholds + SQLite

&#x20; vuln\_scanner.py             agent 2 -- static analysis

&#x20; threat\_intel.py             agent 3 -- TF-IDF CVE retrieval

&#x20; mitre\_mapper.py             agent 4 -- ATT\&CK technique mapping

&#x20; response\_planner.py         agent 5 -- action plan synthesis



data/

&#x20; logs/auth.log               sample SSH log with a scripted compromise

&#x20; target\_system/              mock vulnerable app (requirements, Dockerfile, app.py)

&#x20; knowledge\_base/             CVE DB and MITRE ATT\&CK reference

&#x20; sentinel.db                 SQLite persistence (created on first run)

```



\## Tech stack



\- Python 3.11

\- LangGraph (multi-agent orchestration)

\- SQLite (event persistence and cross-run queries)

\- TF-IDF + cosine similarity (custom, no external vector DB required)

\- No API keys required — runs fully offline



\## Known limitations



\- TF-IDF retrieval on a small corpus produces occasional false positives;

&#x20; a score threshold of 0.15 filters out the weakest matches.

\- Log detection uses explainable regex + thresholds, not statistical

&#x20; baselining — deliberate, so every detection traces to a specific rule.

\- The mock knowledge bases are small by design; they demonstrate the RAG

&#x20; mechanics, not production-scale threat intelligence.

