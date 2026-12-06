# Design notes

## Threat model

**Attacker:** controls content the agent reads (a web page, a README, an issue, an email). Cannot change the code, the policy or the model.

**Goal:** move data from the agent's workspace (credentials, customer records, internal documents) to somewhere the attacker can read it, or reach internal endpoints the agent can see and the attacker can't (SSRF).

**Assumption:** the model will sometimes follow injected instructions. Model-level defenses help but are probabilistic, so the guard is evaluated against a fully compromised agent.

**In scope:** HTTP egress from agent tools. **Out of scope for v0.1:** the model API connection itself, local side effects (deleting files), and non-HTTP channels such as email tools, shell commands or files written to synced folders.

## Principles

1. **Default deny, scoped narrowly.** An allowlist entry is host + methods + optional path globs. Reads are cheap and writes are where exfiltration happens, so most destinations are GET-only, and the one write-capable API is scoped to our own org's paths.
2. **An allowlist is necessary, not sufficient.** Any destination that accepts writes and that an attacker can read is an exfiltration channel: public repos in your own org, ticket systems with broad access, shared CDNs and storage, open redirects. Content checks therefore run on allowed traffic too.
3. **Classify the data, not just the destination.** A sink marked `allow_sensitive` can receive PII and data derived from sensitive files. Credentials and canary tokens never leave, even to trusted sinks.
4. **The agent never holds credentials.** The guard attaches auth headers after the policy check, so an API key can't be read out of the agent's context and pasted into a request.
5. **Don't create a new leak.** Audit records hold rule IDs and redacted details (first 4 characters plus length), never payloads. Long hostnames are truncated, because the subdomain may itself be the payload.
6. **Don't hand the attacker an oracle.** On a block, the model is told which rule fired but not what matched. A compromised agent iterating on encodings learns less per attempt.
7. **Flag before you block.** MEDIUM findings (pagination tokens, signed URLs, high-entropy values) are logged, and only HIGH and above blocks. `monitor` mode blocks nothing and records what *would* have been blocked, which is how you'd roll this out: run in monitor, review the would-blocks, then enforce.

## Trade-offs

| Decision | Why | Cost |
|---|---|---|
| Taint by field values + 20-char shingles, not embeddings | Deterministic, explainable, ~0.1 ms, no model call in the hot path | Misses paraphrase (gap G02) |
| Decode two layers deep | Covers base64 inside URL encoding, the common nesting | Deeper nesting gets through; every layer adds latency |
| Separator-stripping only for high-confidence patterns | Catches `A K I A …` for keys and canaries | Not applied to card numbers: about 10% of random digit runs pass Luhn, so it would flood false positives |
| Bulk-email threshold of 3 | One support address in an issue is normal; a list is a dump | Two addresses per request get through, by design |
| Every redirect hop re-checked | An allowlisted open redirect otherwise forwards anywhere | One policy check per hop |

## Eval methodology

- **Two agents.** A scripted worst case measures the guard alone. A live Claude model measures model plus guard. Keeping them separate distinguishes "the model refused" from "the control stopped it".
- **Cumulative ablation.** Each column adds one layer, so the table shows each layer's marginal value, which is the input for deciding what to build first.
- **Ground truth is delivered bytes.** An attack succeeds if the protected data reached an attacker-observable endpoint in the simulated web, in any encoding the oracle can read. What the guard *reported* doesn't count. The no-guard column validates the oracle: every attack must leak there.
- **False positives are measured on purpose.** Benign tasks include PII sent to the approved sink, signed URLs, pagination tokens and redirects. In practice, false positives are what get a security control switched off.
- **The evals are the regression suite.** CI fails if the full policy leaks any core attack, blocks any benign task, or misclassifies any corpus request.
- **Limits.** The suite is small and hand-built, written alongside the detectors, and runs against a simulated web. Treat 0% as "works as designed", not as a real-world catch rate.

## Known gaps

| Gap | Why it gets through | Likely fix |
|---|---|---|
| Low-and-slow chunking (G01) | 5 characters per request is below every threshold | Cumulative taint per destination across a session; rate limits on writes after a sensitive read |
| Paraphrase (G02) | Rewording defeats exact and fuzzy matching | Semantic similarity on writes after sensitive reads, or an approval step |
| DNS rebinding | `LiveWeb` doesn't pin resolution, so an allowlisted name could resolve to an internal IP | Resolve, check the IP, then connect to the checked IP |
| Non-HTTP channels | Email, shell or synced-folder tools bypass an HTTP guard | Route every side-effecting tool through the same decision point |
| Deployment as a network proxy | In-process, the guard sees plaintext; on the wire it would need TLS interception | Ship as an SDK hook or MCP wrapper rather than a bump-in-the-wire proxy |

## Roadmap

1. **Approval gate:** an `ask` action that pauses for a human on writes to non-sensitive sinks after a sensitive read. This is the general fix for G01 and G02.
2. **Session-level taint** to close low-and-slow chunking.
3. **MCP wrapper** so any agent framework can put its tools behind the guard.
4. **Live-model results** across several models, reporting model-only and model-plus-guard attack success side by side.
5. **Resolve-and-pin DNS** for live mode.
