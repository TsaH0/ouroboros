# Active recon pipeline (run by the operator, not by this server)

Ouroboros captures **passive** traffic, meaning whatever the browser sent. Active recon expands the attack surface beyond that. The user runs it after confirming scope. Each phase has a detailed reference under `ouroboros://recon/<name>`.

## Scope and authorization gate (check every time)
1. The target must belong to an authorized program (a public bug bounty listing or a signed engagement) and be explicitly in scope.
2. Respect rate limits and testing restrictions. Start at 10–20 threads. Many programs forbid automated scanners.
3. No destructive testing (OS shells, mass writes, DoS-style fuzzing) unless the program explicitly allows it.

| Phase | Goal | Common tools | Reference |
|---|---|---|---|
| 1 Subdomain enumeration | Find assets | subfinder, amass, assetfinder, crt.sh | `ouroboros://recon/subdomain-enum` |
| 2 Live host probing | Which hosts respond, on which ports | httpx, naabu, dnsx | `ouroboros://recon/http-probing-and-fingerprinting` |
| 3 Tech fingerprinting | Stack, CMS, WAF | whatweb, httpx -tech-detect | `ouroboros://recon/http-probing-and-fingerprinting` |
| 4 URL and JS discovery | Historical and crawled endpoints | waybackurls, gau, katana | `ouroboros://recon/url-and-endpoint-discovery` |
| 5 Parameter and content discovery | Hidden parameters and files | arjun, ffuf, feroxbuster | `ouroboros://recon/parameter-and-content-discovery` |
| 6 Vulnerability scanning | Known issues | nuclei and class-specific scanners | `ouroboros://recon/vuln-scanning` |
| 7 Reporting | A write-up that triages quickly | — | `ouroboros://recon/reporting` |

## Feeding results back into Ouroboros
1. Passive: `overview`, `list_hosts`, `list_endpoints` show what has already been browsed.
2. Active: the user runs the phases above against in-scope assets.
3. The user browses the newly discovered endpoints through the Ouroboros proxy, which captures them.
4. `triage_summary` and `triage` surface anomalies in the new traffic.
5. Prove with `export_curl` → a modified replay → `compare_flows`.

Ouroboros's Recon view (`:recon`) can run subfinder, gau, waybackurls, whatweb and searchsploit directly against a target the user enters.
