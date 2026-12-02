# Finding validation: the 7-question gate

Run this before calling anything a vulnerability. One failed question kills the finding.

1. **Can an attacker use it right now?** Write down the setup (which accounts are needed), the exact request (from `export_curl`), the result, the impact and the cost. If you can't write the request, kill it.
2. **Is the impact on the program's accepted list?** Check the program policy. Critical examples: account takeover with no user interaction, RCE, SQLi with data exfiltration.
3. **Is the root cause on an in-scope asset?** Check the host with `list_hosts` and `list_scope`. If it's out of scope, kill it.
4. **Does it need privileges the attacker can't get?** "An admin can do X" is not a finding (unless it's privilege escalation). "A non-admin can do an admin's X" is a finding.
5. **Is it already known or accepted?** Check the program's disclosed reports, and use `search_flows` to look for the same endpoint and class. If it's a duplicate, kill it.
6. **Can you prove impact beyond "technically possible"?**
   - XSS: show session or data theft, not just `alert(1)`.
   - SSRF: show internal data, not just a DNS ping.
   - IDOR: show another user's data, not just a `200`. Use `compare_flows` with two identities.
   - If you can only show it's technically possible, downgrade it.
7. **Is it in a class that's invalid on its own?** Never submit these unchained: missing CSP/HSTS, GraphQL introspection, clickjacking on non-sensitive pages, self-XSS, open redirect, DNS-only SSRF, Host header injection, rate limits on search. Chain them instead: open redirect + OAuth → account takeover; SSRF + metadata → critical.

## Before you submit
- It reproduces.
- The impact is demonstrated.
- It isn't a duplicate.
- The report is well formed:
  - Title: `[Bug class] in [endpoint] allows [actor] to [impact]`
  - A curl command that can be copied and pasted
  - Under 600 words
  - A CVSS score that matches the demonstrated impact

## Typical CVSS scores
| Finding | Score |
|---|---|
| IDOR, read PII | 6.5 Medium |
| IDOR, write | 7.5 High |
| Authentication bypass to admin | 9.8 Critical |
| Stored XSS | 8.8 High |
| SQLi with data dump | 8.6 High |
| SSRF to cloud metadata | 9.1 Critical |
