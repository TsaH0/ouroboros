# Tech stack fingerprinting from 404 pages

Default error pages reveal the framework, which tells you which payloads make sense. Look for a 404 among captured flows (`search_flows` with `status: 404`, then `get_flow`). If there isn't one, ask the user to browse to a non-existent path through the proxy.

| Stack | Default 404 signature |
|---|---|
| nginx | `<center><h1>404 Not Found</h1></center><hr><center>nginx/x.y.z` |
| Apache | `<address>Apache/2.4.x (Ubuntu) Server at` |
| IIS | `404 - File or directory not found.` |
| Flask / Werkzeug | `The requested URL was not found on the server. If you entered the URL manually please check your spelling` |
| Django | `<h1>Not Found</h1><p>The requested resource was not found on this server.</p>` |
| FastAPI | `{"detail":"Not Found"}` |
| AIOHTTP | `404: Not Found` (plain text) |
| Express | `<pre>Cannot GET /path</pre>` |
| Fiber | `Cannot GET /path` |
| Gin | `404 page not found` |
| PHP-FPM | `File not found.` |
| Laravel | Tailwind `normalize.css` with `404` beside `Not Found` |
| Symfony | `Oops! An Error Occurred` + `The server returned a "404 Not Found".` |
| Next.js | `404: This page could not be found` + `__NEXT_DATA__` with `/_error` |
| Tomcat | `HTTP Status 404 – Not Found` + `Apache Tomcat/x.y.z` |
| Spring Boot | `Whitelabel Error Page` + `(type=Not Found, status=404)` |
| Jetty | `Error 404 - Not Found.` / `No context on this server matched` |
| Rails | `X-Runtime` response header |
| PHP | `X-Powered-By: PHP/x.y` response header |

## What to hunt first, by stack
- Rails: mass assignment, IDOR on `:id` routes
- Django: IDOR; SSTI via `mark_safe`
- Flask: SSTI via `render_template_string`; SSRF
- Laravel: mass assignment through `$fillable`
- Express: prototype pollution
- Spring Boot: `/actuator/*`
- Next.js: `/_next/data/`
- GraphQL: introspection (`__schema`). This only counts as a finding when chained.

Match template payloads to the engine. For example, use `{{7*7}}` for Jinja2 but Twig-specific payloads for Symfony.
