# pii-code-auditor

A cross-agent skill for **Claude Code**, **OpenCode**, and **Antigravity** to audit application codebases for exposed or mishandled Personally Identifiable Information (PII), Protected Health Information (PHI), and Sensitive Personal Information (SPI), and apply code-level masking, redaction, tokenization, or architectural isolation.

## Repository Structure

```text
pii-code-auditor/
  SKILL.md
  references/
    pii-taxonomy-and-patterns.md
```

## Installation

Copy the `pii-code-auditor/` directory into the skills directory for your agent:

- **Claude Code:**
  - Project-level: `.claude/skills/pii-code-auditor/`
  - User-level: `~/.claude/skills/pii-code-auditor/`
- **OpenCode:**
  - Project-level: `.opencode/skills/pii-code-auditor/` (or `.claude/skills/pii-code-auditor/`)
  - User-level: `~/.config/opencode/skills/pii-code-auditor/`
- **Antigravity:**
  - Project-level: `.gemini/skills/pii-code-auditor/` or `.agents/skills/pii-code-auditor/`
  - User-level: `~/.gemini/skills/pii-code-auditor/` or `~/.agents/skills/pii-code-auditor/`

## Authoritative References

- [PII Tools — PII Examples: Full List of Personal Data Types (2026)](https://pii-tools.com/pii-examples/)
- [Trackingplan — PII Examples & Open-Source PII Regex Library](https://www.trackingplan.com/blog/list-of-personally-identifiable-information) ([GitHub](https://github.com/trackingplan/pii-regex-library))
- [RecordPoint — The Ultimate Guide to Personal Data, PII, PI and Sensitive Information](http://recordpoint.com/guide-to-personal-information-sensitive-data)
- [UC San Diego Blink — PII and PHI: 18 Identifiers](https://blink.ucsd.edu/technology/email/encryption/pii.html)
