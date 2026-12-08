# MyCyberSentinel

A multi-agent security pipeline built with LangGraph. It analyzes sample logs and source code, looks up related CVEs and advisories, maps findings to MITRE ATT&CK, and writes an incident report.

## Architecture

```
START -> log_monitor  --\
                         +--> threat_intel -> mitre_mapper -> response_planner -> END
START -> vuln_scanner --/
```

## Agents

- **Log Monitor:** detects suspicious log activity using regex and thresholds, and stores events in SQLite.
- **Vuln Scanner:** checks dependencies, the Dockerfile and source code for common weaknesses.
- **Threat Intel:** uses TF-IDF to find related CVEs and advisories.
- **MITRE Mapper:** maps findings to ATT&CK techniques using TF-IDF and keywords.
- **Response Planner:** lists containment and fix actions.

An IP seen attacking on more than one date is marked as a repeat offender.

## Run it

```
pip install -r requirements.txt
python main.py
```

## Limitations

- Uses sample data and a small knowledge base.
- Rule-based detection can miss new attack patterns.
- Keyword and TF-IDF matching can give wrong matches.
- No automated tests yet.
