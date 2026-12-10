# PII Taxonomy, Regulatory Mapping, and Detection Patterns

Reference guide for `pii-code-auditor`. Load this file when performing deep classification, building regex/semantic scans, mapping findings to privacy regulations, or implementing de-identification and masking.

## Authoritative Reference Sources

| Source | Primary Focus | URL |
|---|---|---|
| **PII Tools (2026)** | Direct vs. indirect PII, combinatory non-PII escalation, structured & unstructured data | https://pii-tools.com/pii-examples/ |
| **Trackingplan (2026)** | Analytics/`dataLayer`/URL query leaks, credential exposure, country-specific regex library | https://www.trackingplan.com/blog/list-of-personally-identifiable-information |
| **Trackingplan Regex Library** | Open-source country-level regexes (`country_regexes/`) for national IDs, phones, IBANs, SSNs | https://github.com/trackingplan/pii-regex-library |
| **RecordPoint** | Cross-jurisdictional definitions (GDPR, CCPA/CPRA, Australian Privacy Act, NIST), Privacy by Design | http://recordpoint.com/guide-to-personal-information-sensitive-data |
| **UC San Diego Blink (2024)** | 18 HIPAA/HITECH Safe Harbor PHI identifiers (45 CFR 164.514), CA breach laws (SB1386, AB1298, AB370, SB46) | https://blink.ucsd.edu/technology/email/encryption/pii.html |

---

## 1. Direct, Indirect, and Combinatory PII (PII Tools Framework)

- **Direct Identifiers:** Uniquely identify an individual on their own without supplemental context (full legal name, SSN/national ID, passport, driver's license, biometric templates, MRN, personal email/phone). Requires immediate masking, tokenization, or strict access control.
- **Indirect Identifiers (Quasi-Identifiers):** Do not pinpoint an individual alone, but narrow down identity (5-digit ZIP/postal code, birth year, gender, job title, general device ID, IP address).
- **Combinatory / Linkable Escalation:** Non-PII or indirect attributes escalate to regulated PII when joined or serialized together (e.g., `JSON.stringify(user)`, `logger.info({ req.body })`, analytics traits). Classic re-identification triad: **5-digit ZIP + full DOB + gender**. Financial/health flags linked to a user/session ID also escalate to sensitive PII.

---

## 2. The 18 HIPAA / HITECH Safe Harbor PHI Identifiers (45 CFR 164.514)

Per UC San Diego Blink, health information is de-identified under Safe Harbor only when **all 18** identifiers of the individual (and relatives, employers, or household members) are removed:

1. **Names** (full, first, last, initials).
2. **Geographic subdivisions smaller than a State** (street address, city, county, precinct, ZIP code, equivalent geocodes).
   - *3-Digit ZIP Exception:* Initial 3 digits of a ZIP code may be retained only if the geographic unit formed by combining all ZIP codes with those same 3 initial digits contains **more than 20,000 people**; otherwise, replace with `000`.
3. **All elements of dates (except year)** directly related to an individual (DOB, admission, discharge, death) and **all ages over 89** (aggregate into a single `90+` category).
4. **Telephone numbers.**
5. **Fax numbers.**
6. **Email addresses.**
7. **Social Security numbers (SSN).**
8. **Medical Record Numbers (MRN).**
9. **Health plan beneficiary numbers** (insurance IDs).
10. **Account numbers** (financial, credit/debit card).
11. **Certificate/license numbers** (driver's license, professional license, passport).
12. **Vehicle identifiers and serial numbers** (VINs, license plates).
13. **Device identifiers and serial numbers** (IMEI, UDID, medical device serials).
14. **Web Universal Resource Locators (URLs).**
15. **Internet Protocol (IP) address numbers.**
16. **Biometric identifiers** (fingerprints, voiceprints, retinal/iris scans).
17. **Full-face photographs and comparable images.**
18. **Any other unique identifying number, characteristic, or code** (excluding a re-identification code that is not derived from individual information and whose key is not disclosed).

---

## 3. Cross-Jurisdictional Regulatory Mapping (RecordPoint & UCSD Blink)

| Framework | Scope & Key Categories | Code-Level Implications |
|---|---|---|
| **GDPR (EU/UK)** | **Personal Data:** Any info relating to an identified/identifiable natural person (including IPs, cookies, device IDs). **Art. 9 Special Categories:** Race/ethnicity, political opinions, religious/philosophical beliefs, trade union membership, genetic/biometric data, health data, sex life/orientation. | Opt-in consent, data minimization, purpose limitation, retention TTLs. Unsalted/raw SHA-256 hashes remain regulated personal data (Recital 26). |
| **CCPA / CPRA (California)** | **Personal Information (PI):** Info linked to a consumer or household. **Sensitive Personal Information (SPI):** Gov IDs, account log-in + password/credentials, financial account + security code, precise geolocation, race/religion/union, mail/email/SMS contents, genetic/biometric/health/sex life data. | Right to limit use/disclosure of SPI; avoid leaking SPI to third-party ad/analytics pixels without consent/opt-out enforcement. |
| **California Breach Laws (SB1386, AB1298, AB370, SB46)** | Triggered by unencrypted computerized data combining name + SSN, driver's license/CA ID, financial account + access code, medical/health insurance info, or username/email + password/security Q&A. | Never store or log credentials, security Q&A, or unencrypted gov/financial/medical IDs alongside names or emails. |
| **PCI-DSS** | Cardholder Data (PAN, cardholder name, expiration, service code) and Sensitive Authentication Data (CVV/CVC, PIN, magnetic stripe). | Never log, cache, or persist CVV/CVC; tokenize PANs via payment processor (Stripe/Braintree). |

---

## 4. Detection Patterns

### A. Semantic Identifier Patterns (Keys, Columns, Variables, DTOs)

Scan ASTs, schemas, DTOs, and JSON/log payloads for field names matching (case-insensitive):

```regex
# Direct & Contact
\b(full_?name|first_?name|last_?name|middle_?name|maiden_?name|user_?name|email(_?addr(ess)?)?|phone(_?num(ber)?)?|mobile|fax|street_?address|postal_?code|zip_?code)\b

# Gov & Legal IDs
\b(ssn|social_?security|tin|ein|tax_?id|passport(_?no|_?number)?|driver_?s?_?licen[cs]e|national_?id|nin|dni|curp|sin)\b

# Financial & Property
\b(card_?num(ber)?|pan|cvv|cvc|iban|swift|bic|routing_?num(ber)?|account_?num(ber)?|bank_?account|vin|license_?plate)\b

# Health & Biometric (HIPAA)
\b(mrn|medical_?record|patient_?id|diagnosis|icd_?(9|10|11)|health_?plan|insurance_?id|dob|date_?of_?birth|birth_?date|admission_?date|discharge_?date|biometric|fingerprint|face_?id)\b

# Online, Device & Auth
\b(ip_?addr(ess)?|client_?ip|remote_?addr|mac_?addr(ess)?|imei|udid|device_?id|idfa|gaid|lat(itude)?|lon(gitude)?|geo_?loc(ation)?|password|passwd|secret|api_?key|access_?token|refresh_?token|session_?id|security_?answer)\b
```

### B. Value-Based Regex Patterns

Use value regexes carefully to minimize false positives (pair with field context or entropy/checksum checks such as Luhn for PANs). For country-specific national IDs, tax IDs, and IBAN formats, consult https://github.com/trackingplan/pii-regex-library (`country_regexes/`).

| Data Type | Regex Pattern | Notes / False-Positive Guard |
|---|---|---|
| **Email Address** | `[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}` | Exclude `example.com`, `example.org`, `example.net` in test fixtures. |
| **US SSN** | `\b(?!000\|666\|9\d{2})\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b` | Also check unhyphenated 9-digit values when adjacent to `ssn`/`tax` keys. |
| **Payment Card (PAN)** | `\b(?:4\d{12}(?:\d{3})?\|5[1-5]\d{14}\|3[47]\d{13}\|6(?:011\|5\d{2})\d{12})\b` | Validate with Luhn check; ignore test cards (`4242...`) only in isolated unit tests. |
| **US Phone** | `\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b` | Exclude reserved `555-0100`..`555-0199` in test fixtures. |
| **IPv4 Address** | `\b(?:(?:25[0-5]\|2[0-4]\d\|[01]?\d\d?)\.){3}(?:25[0-5]\|2[0-4]\d\|[01]?\d\d?)\b` | Exclude `127.0.0.1`, `0.0.0.0`, and version strings (`1.2.3.4`) by context. |
| **IBAN** | `\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b` | Verify mod-97 checksum or field context (`iban`, `account`). |
| **Vehicle VIN** | `\b[A-HJ-NPR-Z0-9]{17}\b` | Excludes `I`, `O`, `Q`; require `vin`/`vehicle` context to avoid random 17-char IDs. |
| **URL Query PII** | `[?&](email\|phone\|ssn\|dob\|name\|token\|password\|api_?key)=[^&\s]+` | High-severity leak vector in `GET` requests, `fetch()`, redirects, and `dataLayer`. |

---

## 5. Remediation & Masking Reference Patterns

### Structured Log Redaction

- **Node.js (Pino):**
  ```js
  const logger = pino({
    redact: {
      paths: ['req.headers.authorization', '*.password', '*.ssn', '*.email', 'user.phone'],
      censor: '***REDACTED***',
    },
  });
  ```
- **Python (`logging.Filter` / `structlog` processor):**
  ```python
  SENSITIVE_KEYS = {"password", "ssn", "email", "phone", "token", "dob", "mrn"}

  def redact_processor(logger, method_name, event_dict):
      for key in list(event_dict.keys()):
          if key.lower() in SENSITIVE_KEYS:
              event_dict[key] = "***REDACTED***"
      return event_dict
  ```

### Analytics & URL Sanitization

- Never pass PII in `GET` query parameters (`?email=...`); move to `POST` JSON bodies or opaque internal user UUIDs.
- Strip direct and combinatory PII before `dataLayer.push(...)` or third-party SDK calls (`gtag`, `analytics.track`, Sentry `beforeSend`).
- If cross-session correlation is required, use **keyed HMAC-SHA256** with a rotated server-side secret pepper (`hmac.new(PEPPER, email.lower().strip().encode(), "sha256").hexdigest()`) and document that it remains pseudonymized data under GDPR.

### HIPAA Safe Harbor De-identification Helper

- **ZIP code:** Keep first 3 digits if population > 20,000, else `"000"`.
- **Dates:** Retain year only (`YYYY`).
- **Age:** Cap values `> 89` to `"90+"`.

### Test Data Hygiene

- Replace real-looking emails, phones, and IDs in fixtures/seeds with RFC 2606 domains (`@example.com`, `@example.org`), `000-00-0000` / `555-0100`–`555-0199`, or deterministic synthetic generators (e.g., Faker with fixed seed).
