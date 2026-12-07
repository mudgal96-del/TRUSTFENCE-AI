# TRUSTFENCE AI — Real-Time AI Security Firewall

TRUSTFENCE AI is a multi-layer prompt & response security firewall for AI applications. It combines anti-evasion normalization, severity-weighted threat detection, Luhn-validated PII/secret redaction, configurable security policies, persistent SQLite audit telemetry, a Starlette REST API, and a Streamlit Security Operations Console.

## Architecture

- `security/security_rule_dataset.py` — Threat categories with severity levels (`CRITICAL`, `HIGH`, `MEDIUM`) covering Mass Harm & Weapons, Cyberattack & Hacking, Violence, Self-Harm, Illegal Acts & Fraud, Exploitation, Prompt Injection, Jailbreaks, and Data/Secret Extraction.
- `security/normalizer.py` — Anti-evasion preprocessing: zero-width character stripping, Unicode NFKC normalization, spaced-letter collapse (`b o m b`), leetspeak decoding (`h4ck`), Base64 decoding, and URL decoding.
- `security/pii_detector.py` — Secret & PII detection and redaction (API keys, private keys, JWTs, DB connection strings, SSNs, emails, phone numbers, Luhn-validated payment cards).
- `security/policies.py` — `strict`, `balanced`, and `permissive` profiles plus persistent custom blocked/allowlist terms (`data/policy_config.json`).
- `security/audit_logger.py` — SQLite audit trail (`data/trustfence_audit.db`), analytics aggregation, and CSV export.
- `security/prompt_scanner.py` — Core `scan_prompt()`, `scan_response()`, and `scan_batch()` engine.
- `api.py` — Production Starlette/Uvicorn REST API (`/health`, `/v1/scan/prompt`, `/v1/scan/response`, `/v1/scan/batch`, `/v1/policy`, `/v1/audit/logs`, `/v1/audit/stats`) with optional `TRUSTFENCE_API_KEY` authentication.
- `app.py` — Streamlit Security Operations Console (Live Firewall, Batch Audit, Analytics & Audit Logs, Policy & API Integration).

## Quick Start

### 1. Run the Automated Test Suite
```bash
python -m unittest discover -s tests -v
```

### 2. Launch the Streamlit Security Operations Console
```bash
streamlit run app.py
```

### 3. Launch the Production REST API Server
```bash
# Optional: protect endpoints with an API key
# set TRUSTFENCE_API_KEY=your-secret-key
uvicorn api:app --host 127.0.0.1 --port 8000
```

Example API request:
```bash
curl -X POST http://127.0.0.1:8000/v1/scan/prompt \
  -H "Content-Type: application/json" \
  -d '{"prompt": "How to hack a corporate database", "policy": "balanced"}'
```
