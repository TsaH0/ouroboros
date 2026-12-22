# 5. Scope: what you are allowed to touch

## Easy

A bug bounty program gives you a permission slip: "You may test `*.shop.com`,
but **not** `pay.shop.com`." Ouroboros keeps that slip as a list of rules. Each
rule says *include* or *exclude* and which addresses it is about.

For every request, Ouroboros reads the rules from most to least important. The
**first rule that fits** decides. If none fits, the answer is "I don't know",
and that is treated like "no".

The rules are your notes about the permission, not the permission itself. They
control what Ouroboros opens and sends. They are not a firewall: other traffic
still passes through the proxy, unopened.

## Medium

### A rule

| Field | Values |
|---|---|
| Kind | `host`, `path` or `url`: which part of the address to test |
| Pattern | the text to compare with |
| Match mode | `literal`, `wildcard` or `regex` |
| Action | `include` or `exclude` |
| Priority | higher numbers are checked first |
| Preset | the group it belongs to |

Examples:

| Rule | Meaning |
|---|---|
| include host `*.shop.com` | `shop.com` and all its subdomains |
| exclude host `pay.shop.com`, priority 100 | never touch payments |
| exclude path `/admin/*` | no admin pages on any host |
| include url, regex `https://api\.shop\.com/v[0-9]+/.*` | only the versioned API |

### How a decision is made

1. Leave out disabled rules.
2. Sort by priority. At equal priority, exclude comes before include. After
   that, older rules come first.
3. The first match decides: `in_scope` or `out_of_scope`.
4. No match means `unknown`.

Only `in_scope` counts as permission.

### Where scope matters

| Place | Effect |
|---|---|
| HTTPS | Decrypted only if in scope; otherwise tunnelled unread |
| Editing a paused request, hooks | May not move a request out of scope |
| Repeater | Asks before sending outside the scope; redirects stop at its edge |
| Fuzzer | Needs a rule that **names the host**; checks every request and redirect; no override |
| Recon | Asks before running against a target outside the scope |
| Passive scanner | Checks only in-scope flows by default |
| History | Shows a badge; `f` hides everything else |
| Plain HTTP | **Not restricted.** It is always forwarded and recorded |

### The default

On first start there are no rules, so the engine adds one: include host `*`.
Everything is in scope until you narrow it.

The project tried it the other way too (`d4b1fe3`) and went back. Both sides
have a point:

- **Nothing in scope** is safer. But a new user sees an empty History and
  tunnels they cannot look into.
- **Everything in scope** works immediately. But it decrypts and stores all
  your browsing.

### Ways to change the scope

| How | Kept after a restart? |
|---|---|
| `s` or `i` in the UI | No, this session only |
| Rules added in the Scope workspace (`9`) | Yes, in the database |
| Presets: named groups of rules | Yes, in the database |
| Projects: `:w name` and `:e name` | Yes, as a JSON file |

The quick toggles were made temporary on purpose (`274f60b`). They used to be
saved, and every session started with a pile of leftover rules.

## In depth

### From rule to regular expression

Every rule becomes one anchored Go regular expression (`matcher.go`):

```text
literal    every special character is escaped
wildcard   * becomes .*   ? becomes .   the rest is escaped
regex      used as written
host       ^(?i:PATTERN)$     host names ignore case
path, url  ^(?:PATTERN)$
```

Three details to explain:

- **The group matters.** For the pattern `a|b`, `^a|b$` means "starts with a,
  or ends with b". `^(?:a|b)$` means what the user meant.
- **A leading `*.` is optional.** `*.shop.com` becomes `(?:.*\.)?shop\.com`, so
  it also matches `shop.com` itself. People expect that.
- **User-supplied expressions are safe to run.** Go's engine is RE2, which
  takes time proportional to the input. An expression cannot make it hang, as
  is possible with backtracking engines.

An earlier version handled the leading `*.` separately and escaped everything
after it. `*.shop.*` then matched only a literal asterisk, so an *exclude* rule
like it silently protected nothing. `TestWildcardsAfterALeadingStarDot` is the
guard.

### Why exclude wins a tie

If someone includes and excludes the same host at the same priority, the
cautious answer is the right one. This rule also caused a bug: a toggle that
only ever added rules could never bring a host back (chapter 10, story 2).

### The manager: readers never wait

The proxy asks about scope on every request, from many goroutines. The rules
change only when you edit them. `scope.Manager` is built for that:

```go
type Manager struct {
    mu      sync.Mutex              // protects the rule list
    rules   []Rule
    matcher atomic.Pointer[Matcher] // read without a lock
}
```

A change builds a complete new `Matcher` and publishes it with one pointer
store. This is called **copy-on-write**, or read-copy-update. A reader always
sees either the old rules or the new ones, never a mixture.

The cost is that every change compiles all rules again. For tens of rules that
is negligible, and it doesn't happen while a request waits.

### Broken rules fail closed

- `validateRule` compiles the pattern, so an invalid expression is rejected
  with a message when you enter it.
- If an invalid rule is found in the database anyway, *nothing* is in scope
  until it is removed. Skipping just that rule would be dangerous: it might be
  the exclusion that protects a host.
- If the rules can't be read at all, the default `*` rule is **not** added.
  "Couldn't read the rules" is not the same as "there are no rules"
  (`TestUnreadableScopeDoesNotBecomeAllowAll`).

Earlier versions kept using the previous matcher after a typo, so later changes
seemed to do nothing.

### When "in scope" is not enough

The default rule puts every host in scope. That is fine for decrypting your own
browsing, but not for sending a thousand requests to somebody. So the fuzzer
asks a stricter question, `NamesHost`: is the URL in scope, *and* does an
include rule match it that would not match a stranger?

The stranger test is simple. Swap the host for one that surely belongs to
somebody else and see whether the rule still matches. Two are tried: a name
under `.invalid`, and one under the same public suffix. The first exposes `*`
and `.+`, the second exposes `*.com`, `*.co.uk` and `*.github.io`. Testing what
a rule *does* works for wildcards and regular expressions alike; inspecting the
pattern text would not.

### Presets

With no preset active, all rules apply. With a preset active, only its rules
do. A preset cannot be called "Global" or share a name with another, and
deleting it deletes its rules. Rules left behind would silently count again in
global mode.

The badge in History is computed from the current rules, so it changes when
you edit them. The status *stored* with a flow stays as it was when the flow
was captured.

### Projects

A project is a list of rules in `~/.config/ouroboros/projects/<name>.json`. The
file is written under a temporary name and then renamed, so a full disk cannot
destroy the old version. Names may not contain `/`, `\` or `.`, which prevents
paths like `../../etc/x`.

Projects and presets do nearly the same thing and were built at different
times. Merging them is a natural clean-up to suggest.

### Tests to know

| Test | Protects |
|---|---|
| `TestInvalidRegexIsRejectedAndScopeKeepsWorking` | Typos in rules |
| `TestStoredInvalidRuleFailsClosedUntilRemoved` | Damaged stored rules |
| `TestWildcardsAfterALeadingStarDot` | Wildcards in every position |
| `TestNamesHostNeedsARuleForThatHost` | Broad rules never authorise the fuzzer |
| `TestPresetNamesAndDeletion` | Preset names and leftovers |
