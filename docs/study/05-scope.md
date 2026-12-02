# 5. Scope: what you are allowed to touch

## ELI10

A bug-bounty program gives you a permission slip: "You may test
`*.shop.com`, but **not** `pay.shop.com`." Ouroboros keeps that slip as a
list of rules. Each rule says *include* or *exclude* and how to match an
address. When a request comes in, Ouroboros reads the rules from the most
important to the least important, and the **first rule that fits** decides.
If no rule fits, the answer is "I don't know", which is treated like "no".

Ouroboros checks the slip before it opens locked boxes (HTTPS), before
Repeater sends anything, and before Recon sends scouts.

## ELI-Fresher

### A rule

```go
type Rule struct {
    Kind      RuleKind  // host | path | url      — which part of the URL to test
    Pattern   string
    MatchMode MatchMode // literal | wildcard | regex
    Action    Action    // include | exclude
    Enabled   bool
    Priority  int       // higher is checked first
    PresetID  string    // which named preset it belongs to ("" = global)
    ...
}
```

Examples:

| Rule | Meaning |
|---|---|
| host, wildcard, `*.shop.com`, include | `shop.com` and every subdomain |
| host, literal, `pay.shop.com`, exclude, priority 100 | never touch payments |
| path, wildcard, `/admin/*`, exclude | no admin paths on any in-scope host |
| url, regex, `https://api\.shop\.com/v[0-9]+/.*`, include | versioned API only |

### Evaluation

1. Drop disabled rules.
2. Sort by **priority descending**; at equal priority **exclude before
   include**; then by creation time.
3. Walk the list; the first rule whose pattern matches decides:
   include → `in_scope`, exclude → `out_of_scope`.
4. Nothing matched → `unknown`.

Every enforcement point treats only `in_scope` as allowed. "Unknown" is
not permission.

### Where scope is enforced

| Place | What happens |
|---|---|
| HTTPS `CONNECT` | In scope → decrypt (MITM). Otherwise blind tunnel, nothing recorded but host + duration. |
| Repeater | Not in scope → `Replay` refuses with `ErrOutOfScope`; the Repeater asks `y`/`n`, and `y` sends through `ReplayOverride`. (Before the chapter 10 bug 1 fix the prompt was never raised and nothing happened.) |
| Recon | Target not in scope → prompt; running requires `y`. |
| History | `f` filters to in-scope flows; the Scope column shows ✓ / ✗ / · live. |
| Plain HTTP | **Not enforced**: every plain-HTTP request is proxied and recorded; only its badge shows scope. |

### The default: everything

On first start (no rules in the database) `main.go` adds one rule:
host `*` wildcard include, priority 0. So everything is in scope and
visible, and you narrow it down.

This was **reversed and then reversed back**. Commit `d4b1fe3` removed
the default allow-all ("start with empty scope, no more Firefox background
traffic polluting history") and turned the History filter on by default.
Later work restored the `*` default and the filter defaults to **off**
("show ALL traffic by default; press f to filter"). The trade-off you
should be able to argue both ways:

- **Empty by default** is *safer* (nothing is decrypted or replayed until
  you declare a target) but confusing: the first thing a new user sees is
  an empty History and certificate-less tunnels.
- **Everything by default** is *usable* (you see traffic immediately) but
  decrypts and stores all your browsing until you narrow scope.

### Three ways to change scope

| How | Persisted? | Used for |
|---|---|---|
| `s` in History (toggle the selected host) | **No**, session only | quick "this one in/out" |
| `i` (import selected host as include) | **No**, session only | quick add |
| `a` in Scope pane (4-step wizard: action → kind → pattern → priority) | **Yes**, SQLite | real engagement rules |
| `:w name` / `:e name` / `P` picker (projects) | **Yes**, JSON file | switch whole rule sets |
| Presets (`n` in Scope, `p` in History) | **Yes**, SQLite | named rule groups (Caido-style) |

Session-only toggles were a deliberate change (`274f60b`): toggling with
`s` used to write rules to the database, so every session started with a
pile of stale rules.

The wizard infers match mode from the pattern: a `re:` prefix means regex,
any `*` or `?` means wildcard, otherwise literal.

## ELI-Professional

### Compiling rules to regular expressions

Every rule, whatever its mode, compiles to **one anchored Go regexp**
(`matcher.go` `compilePattern`):

```text
literal   pattern → regexp.QuoteMeta(pattern)
wildcard  pattern → * → .*   ? → .   everything else QuoteMeta'd
regex     pattern → as is
host kind  → ^(?i:PATTERN)$      (case-insensitive: DNS names are)
path/url   → ^(?:PATTERN)$
```

Two details to be able to explain:

- **Anchoring with a group.** Wrapping a user regex as `^(?:...)$` rather
  than `^...$` matters for alternation: `a|b` must become `^(?:a|b)$`, not
  `^a|b$` (which means "starts with a, or ends with b").
- **The `*.` special case.** `*.shop.com` compiles to
  `(.*\.shop\.com|shop\.com)`, so the apex domain matches too. That is
  what users mean ("the shop.com program"), and it is what Caido/Burp
  do. Without it, `*.shop.com` would not cover `shop.com` itself.

Go's `regexp` is RE2: matching is **linear time** in the input, so a
user-supplied regex cannot cause catastrophic backtracking (ReDoS) in the
proxy's hot path. Worth saying when asked "is it safe to accept regexes
from users?"

What each kind matches against (`matchRule`):

- host → `u.Hostname()` (port stripped)
- path → `u.Path`
- url → `u.String()`

### Ordering is a total order

```go
sort.Slice(compiled, func(i, j int) bool {
    if pi != pj { return pi > pj }               // priority desc
    if ai != aj { return ai == ActionExclude }   // exclude first on ties
    return created[i].Before(created[j])         // then age
})
```

"Exclude wins ties" is a *safety* default: if a user adds include and
exclude for the same host at the same priority, the conservative answer
wins. (It also caused a real bug: toggling with `s` added rules without
removing old ones, so after two presses exclude always won and the host
could never come back in scope. Chapter 10, story 2.)

### The Manager: copy-on-write with an atomic pointer

`scope.Manager` is shared by the proxy (many goroutines, every request)
and the UI (one goroutine, occasional edits). Its design:

```go
type Manager struct {
    mu      sync.Mutex             // protects rules, presets, activePresetID
    rules   []Rule
    matcher atomic.Pointer[Matcher] // read without any lock
    ...
}

func (m *Manager) Status(u *url.URL) model.ScopeStatus {
    matcher := m.matcher.Load()     // one atomic load
    if matcher == nil { return StatusUnknown }
    return matcher.Status(u)
}

func (m *Manager) rebuild() {
    m.mu.Lock(); rules := copy(m.rules); m.mu.Unlock()
    matcher, err := NewMatcher(rules)   // compile outside the lock
    if err != nil { return }            // keep the old matcher
    m.matcher.Store(matcher)            // publish
}
```

This is the **read-copy-update** pattern: readers (the hot path) never
block and always see a complete, consistent, immutable matcher; writers
build a new one and publish it with a single pointer store. A request that
started evaluating against the old matcher finishes with the old matcher.

Trade-offs and sharp edges:

- **A bad regex is silently ignored.** If any rule fails to compile,
  `rebuild` returns and the *previous* matcher stays active. Validation
  (`validateRule`) checks kind/mode/action and non-empty pattern but does
  not compile the regex, so a typo like `re:(` is accepted, saved, and
  then makes every *later* change appear to do nothing. Better: compile in
  `validateRule` and return the error to the wizard.
- **Writers can race each other.** Two concurrent `rebuild`s could publish
  out of order (older rules last). Only the UI goroutine writes, so this
  does not happen today.
- **Cost:** each change recompiles every rule. With tens of rules that is
  microseconds; it is not on the request path.

### Presets and global mode

A preset is a named group of rules (`scope_presets` table; rules carry a
`preset_id`). The manager is in either:

- **global mode** (`activePresetID == ""`): `LoadScopeRules` returns
  *all* rules from every preset, and they all apply;
- **preset mode**: only that preset's rules apply.

New rules are stamped with the active preset. Activating a preset is
display-plus-enforcement (the matcher changes), but flow rows in the
database are not rewritten: the Scope column is computed live from the
manager, not from the `scope_status` stored at capture time
(`d4b1fe3`: "scope badges computed from live scope.Manager, not stale flow
data").

### Projects (`internal/project`)

`:w name` writes the current rules as `~/.config/ouroboros/projects/name.json`
(mode 0600); `:e name` loads them with `ReplaceRules` (in memory only, no
database write). `validateName` rejects `/`, `\` and `.` to prevent path
traversal (`../../etc/x`). The `strings.ContainsAny(name, "/\\..")` call
lists `.` twice; harmless.

Two layers now overlap (projects in JSON files, presets in SQLite) because
they were built at different times. Unifying them is a natural cleanup.

### Session rules vs persisted rules

`AddRuleInMemory` / `RemoveHostRulesInMemory` change `m.rules` and rebuild
but skip the store. They survive until the next `Load` or
`ActivatePreset`, which re-read rules from the database and silently drop
the session rules. That is consistent with "session only", but switching
preset mid-session also loses your quick toggles.
