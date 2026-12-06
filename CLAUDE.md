# CLAUDE.md

Guidance for Claude Code when working in this repo.

## What this is

A default-deny egress guard for tool-using AI agents, plus the eval suite that measures it. Python 3.10+, standard library only.

## Commands

- `python -m unittest`: unit tests plus the eval regression gate
- `python -m egress_guard eval`: full report, written to `evals/results/latest.md`
- `python -m egress_guard demo <ID>`: replay one scenario (`--list` to see them)
- `python -m egress_guard check METHOD URL --body ...`: classify one request

## Conventions

- No third-party dependencies.
- Every new detector needs three things: a corpus case it catches, a benign corpus case it must not block, and a unit test.
- Rule IDs are stable: EG-D destination, EG-S secrets, EG-C canary, EG-P PII, EG-X encoding, EG-T taint, EG-B budget. Never renumber.
- Never put payload content in findings or audit logs. Use `dlp.redact()`.
- Never commit secret-looking strings. Test secrets are synthesized at runtime in `egress_guard/evals/fixtures.py`.
- If a known-gap scenario starts being blocked, move it into the attack set and update README.md and DESIGN.md.
- Regenerate `evals/results/latest.md` after any detector or policy change.
