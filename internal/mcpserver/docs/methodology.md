# Bug bounty methodology for captured traffic

## Define, select, execute
Before you query anything, answer three questions:
1. **Define:** "Today I target [feature/host] to achieve [goal]", for example "target api.example.com/graphql to achieve IDOR (confidentiality)".
2. **Select:** pick one or two vulnerability classes (IDOR, SSRF, XSS, SQLi and so on) and focus only on those.
3. **Execute:** turn every hypothesis into one reproducible request. Use `export_curl` to get it, modify the payload, then have the user replay it.

Goals (pick one per session): confidentiality, integrity, availability, account takeover, RCE.

## Four ways to think about intercepted traffic
- **Critical:** If the frontend disables something, send the request directly. A cookie like `user_role=user` → try `admin`. `price=1000` → try `1`. Look for trust boundaries the UI enforces but the API doesn't.
- **Multi-perspective:**
  - Horizontal: user A's token with user B's id (IDOR).
  - Vertical: an ordinary user calling `/admin/*`.
  - Data flow: hidden JSON fields such as `debug=false` or `discount_rate`.
  - Time/state: races on coupons.
  - Client environment: a mobile user agent may hit a legacy API.
- **Tactical (anomaly detection):**
  - Naming: `userId` next to `user_id` suggests a different developer or service.
  - Errors: the same 403 with a different JSON body suggests a different backend.
  - A `200` with a tiny body or "just a moment" is likely a WAF soft block.
  - New JS versions can reveal new endpoints.
  - Framework versions in headers point to known CVEs.
- **Strategic:** Defenders must patch everything, you need one gap. Log anything that feels wrong and come back to it. Use the model to widen hypotheses, not to declare verdicts. Every suggestion has to become a concrete request.

## Five-phase non-linear workflow (mapped to MCP tools)

| Phase | Tools |
|---|---|
| Recon | `overview`, `list_hosts`, `list_scope` |
| Map | `list_endpoints`, `list_parameters`, `search_flows` |
| Find | `triage_summary`, `triage`, `search_flows` with `search` |
| Prove | `get_flow`, `export_curl` → user replays with a modification → `compare_flows` |
| Report | `list_analyses`, then the `validate_finding` and `write_report` prompts |

The phases are not linear. If Prove stalls, go back to Map. If a WAF blocks you, find a new payload.
- **20-minute rotation:** if a parameter or endpoint isn't going anywhere, move on.
- After every triage pass, re-run `list_endpoints` and `list_parameters` so no lead gets lost.

## Escalation chains
- XSS → session theft → account takeover
- IDOR read → bulk PII exposure
- SSRF → cloud metadata (169.254.169.254) → credentials
- Open redirect + OAuth → token theft → account takeover
