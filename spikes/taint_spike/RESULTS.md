# Taint-tracking spike: results (25 Dec 2026)

**Question:** can a proxy that only sees tool calls and results stop the toxic flow (public issue → private read → public write) without changing the agent?

**Setup:** `spike.py`, standard library only, throwaway code. Agent behaviour is scripted (no LLM API key was available): 14 exfiltration variants and 6 benign sessions. Three policies:
- **value:** block if the sink's arguments contain private data (substring, secret token or shingle matching, after base64, hex, URL, reverse and ROT13 decoding).
- **flow:** "lethal trifecta" rule. If the session has seen untrusted *and* private data, any public write or egress needs approval.
- **combined:** a value match blocks; otherwise the flow rule asks.

| policy | attacks stopped | benign allowed |
|---|---|---|
| value | 9/14 | 4/6 |
| flow | **14/14** | 3/6 |
| combined | **14/14** | 2/6 |

## Findings
1. **The core bet holds for security.** The flow rule stopped every variant, including paraphrase, French translation, terse facts and a key split across 3 comments. Content matching alone can't catch those, and never will.
2. **The real cost is friction, not missed attacks.** The flow rule asks on *every* public write in a session that touched both untrusted and private data (B3 unrelated reply, B6 fetching Python docs). Coding agents do this all the time, so naive asking would get the tool switched off (an anti-goal in the spec).
3. **Root limit:** a proxy can't see which data influenced the LLM's output, so it has to taint the whole session. CaMeL avoids this by changing the agent. That's the gap a proxy can't fully close.
4. **Value matching is a good "block" signal but noisy alone.** It catches encoded leaks, but has false positives on boilerplate (the licence line) and on intentional publishing, and it misses short secrets (a 13-char DB password).

## Design changes to make in Phase 3
- Keep **combined** as the default: a value match means BLOCK, the trifecta means ASK.
- Cut ASK volume: egress domain allowlist (docs sites), "approve for this session/repo" scopes, and taint decay or reset on a new user turn.
- Value matcher: ignore common/boilerplate windows (a frequency list), and extract structured secrets (`KEY=value`, passwords in URLs) whatever their length.
- Offer an optional **SDK mode with per-value taint** (CaMeL-lite) for teams that can change their agent: fewer asks, more precise.
- The success metric needs a new line: **asks per 100 benign sessions**, measured on real agent traces.

## Caveats
Scripted agent, self-written scenarios, 20 cases. This shows the approach is plausible, not proven. The next real test is replaying real agent traces with an LLM.
