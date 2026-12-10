---
name: pii-code-auditor
description: Use when scanning, auditing, reviewing, scrubbing, redacting, masking, tokenizing, or fixing PII, PHI, sensitive personal data leaks, or privacy compliance issues (GDPR, CCPA/CPRA, HIPAA, PCI-DSS) in source code, logs, configs, analytics, data layers, or test fixtures.
---

# PII Code Auditor

Audit application codebases for exposed or mishandled Personally Identifiable Information (PII), Protected Health Information (PHI), and Sensitive Personal Information (SPI), and apply code-level masking, redaction, tokenization, or architectural isolation.

## When to Use

- Auditing repositories, PRs, logs, API payloads, frontend analytics/`dataLayer` pushes, or database schemas for PII/PHI exposure.
- Masking, redacting, hashing, or scrubbing sensitive fields in logging frameworks, error trackers, or telemetry streams.
- Replacing hardcoded test fixtures, mock payloads, or seed scripts containing real or unmasked PII.
- Remediating privacy compliance gaps (GDPR, CCPA/CPRA, HIPAA Safe Harbor, PCI-DSS) in application code.

## Reference Taxonomy and Sources

Load [references/pii-taxonomy-and-patterns.md](references/pii-taxonomy-and-patterns.md) when performing deep classification, regex construction, or regulatory mapping. All detection categories, sensitivity tiers, and remediation rules in this skill are grounded in these authoritative references:

- **PII Tools (2026)** — *PII Examples: Full List of Personal Data Types (2026)*. Direct vs. indirect PII distinctions, combinatory non-PII escalation (financial/health data), and structured/unstructured artifact categories: https://pii-tools.com/pii-examples/
- **Trackingplan (2026)** — *PII examples: the full list by category* & open-source `pii-regex-library`. Frontend/analytics leakage vectors (`dataLayer`, URL query parameters, third-party pixels), credential/session exposure, and country-specific regex detection patterns: https://www.trackingplan.com/blog/list-of-personally-identifiable-information and https://github.com/trackingplan/pii-regex-library
- **RecordPoint** — *The Ultimate Guide to Personal Data, PII, PI and Sensitive Information*. Cross-jurisdictional taxonomy (GDPR Personal Data & Art. 9 Special Categories, CCPA/CPRA Personal Information & SPI, Australian Privacy Act, NIST PII) and Privacy by Design minimization rules: http://recordpoint.com/guide-to-personal-information-sensitive-data
- **UC San Diego Blink (2024)** — *PII and PHI: 18 Identifiers*. The 18 HIPAA/HITECH Safe Harbor PHI identifiers (45 CFR 164.514), California breach law triggers (SB1386, AB1298, AB370, SB46), and de-identification thresholds: https://blink.ucsd.edu/technology/email/encryption/pii.html

## Audit and Remediation Workflow

### 1. Scope and Inventory the Codebase

- Identify target files: backend services, API controllers/serializers, logging middleware, frontend tracking/GTM `dataLayer` pushes, URL builders, SQL migrations/models, `.env`/config files, and test fixtures/seed data.
- Exclude vendored dependencies (`node_modules`, `vendor`, `.venv`) and build artifacts unless specifically requested.

### 2. Scan for PII, PHI, and Sensitive Data Across All Categories

Search using both **semantic identifier matching** (variable names, JSON keys, DB columns, DTO fields) and **value/regex pattern matching** across these core classes (see [references/pii-taxonomy-and-patterns.md](references/pii-taxonomy-and-patterns.md) for the full list and regexes):

- **Direct Identifiers:** Full/first/last/maiden names, aliases, usernames, email addresses, physical/postal addresses, phone and fax numbers, full-face photos/avatars.
- **Government & Legal IDs:** SSNs, TIN/EINs, passport numbers, driver's license / state ID numbers, national IDs, military IDs.
- **Financial & Property Data:** Credit/debit card PANs, CVV/CVC, bank account/routing numbers, IBAN/SWIFT, tax/income records, vehicle VINs, license plates, property title numbers.
- **Health & Biometric Data (HIPAA 18 PHI & GDPR Special Categories):** Medical Record Numbers (MRNs), health plan beneficiary/insurance IDs, diagnoses/ICD codes, treatment/claims history, biometric templates (fingerprints, voiceprints, face/retina geometry), genetic data, ages over 89, and individual-linked dates (DOB, admission, discharge, death).
- **Online, Network & Device Identifiers:** IPv4/IPv6 addresses, MAC addresses, device serials/IMEI/UDIDs, cookies/advertising IDs, precise geolocation/geocodes, personal URLs, and auth secrets (passwords, session tokens, API keys, security Q&A).
- **Protected Characteristics & Inferences (CCPA / GDPR Art. 9):** Race, ethnicity, national origin, religion, political opinions, union membership, sexual orientation/sex life, criminal history, education/FERPA records, employment history, and behavioral/profiling inferences.

### 3. Classify Risk and Leakage Vectors

For each finding, record:

- **Location:** `file_path:line_number` and code symbol/context.
- **Data Type & Source Classification:** Map to the four reference frameworks (e.g., HIPAA PHI Identifier #7 SSN, GDPR Art. 9 Special Category, CCPA SPI, Trackingplan Analytics Leak).
- **Severity:**
  - **Critical:** Raw credentials, SSNs/government IDs, unmasked PCI card data, or PHI transmitted to third-party analytics/logs or stored unencrypted.
  - **High:** Direct identifiers (names, emails, phones, IPs, exact dates/ZIPs) sent in URL query strings, third-party pixels, or plaintext application logs.
  - **Medium:** Quasi-identifiers (5-digit ZIP, DOB year, device IDs) logged without aggregation or combined in ways that enable re-identification (per PII Tools combinatory rule).
  - **Low:** Synthetic/mock PII in test fixtures using real-looking formats instead of reserved ranges (e.g., `555` numbers, RFC 2606 domains) or missing schema retention/classification tags.

### 4. Apply Fixes and Masking Patterns

Remediate findings cleanly without breaking application contracts:

- **Structured Log Redaction:** Add log filters/formatters (e.g., `structlog`/`logging` filters in Python, Pino `redact` paths in Node.js, Serilog destructuring policies in .NET) to mask sensitive keys (`***REDACTED***` or partial masks like `***-**-1234` where last-4 is operationally required).
- **Analytics & URL Sanitization (Trackingplan rules):** Strip PII from URL query parameters (`?email=...` -> `POST` body or opaque ID); scrub `dataLayer.push` and telemetry payloads; enforce server-side tagging proxies before third-party forwarding.
- **Pseudonymization vs. Anonymization:** When analytics requires correlation, use keyed HMAC-SHA256 with a rotated secret pepper rather than raw SHA-256 (noting per Trackingplan/GDPR Recital 26 that salted/keyed hashes remain pseudonymized personal data subject to consent).
- **HIPAA Safe Harbor De-identification (UCSD Blink rules):** Truncate ZIP codes to initial 3 digits (or `000` if the 3-digit area population is 20,000 or fewer), strip month/day from dates (retain year only), and aggregate ages over 89 into a `90+` bucket.
- **Payment & Credential Isolation:** Replace raw card fields with payment gateway tokens (Stripe/Braintree) and remove credentials/session tokens from client storage or event payloads.
- **Test Data Hygiene:** Replace realistic PII in tests/seeds with deterministic synthetic generators or RFC-reserved values (`user@example.com`, `000-00-0000`).

### 5. Produce the Audit Report and Verify

Summarize findings in a structured table (`Severity | File:Line | PII Category | Regulatory/Reference Basis | Leakage Vector | Remediation Applied`), followed by verification steps (grep/regex regression checks and unit tests confirming masking).

## Gotchas

- **Raw SHA-256 is not anonymization:** Under GDPR Recital 26 (highlighted by Trackingplan), unsalted hashes of emails or phone numbers are easily reversed via rainbow tables and remain regulated personal data. Always document consent requirements or use keyed HMAC/tokenization.
- **Combinatory PII escalation:** As noted by PII Tools, standalone attributes (e.g., ZIP code + birth date + gender, or financial/health flags) become sensitive PII when joined in logs or analytics payloads. Audit object serialization (`JSON.stringify(user)`, `logger.info(req.body)`), not just individual fields.
- **HIPAA 3-digit ZIP exception:** Stripping street address alone does not satisfy HIPAA Safe Harbor (45 CFR 164.514). Full 5-digit ZIP codes and exact MM/DD dates linked to a patient must also be truncated or generalized.
- **URL query parameter leaks:** Even if backend logs redact headers/bodies, PII placed in `GET` query strings leaks into web server access logs, browser history, and third-party `Referer` headers.
