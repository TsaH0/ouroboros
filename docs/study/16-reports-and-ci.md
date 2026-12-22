# 16. Reports and CI: sharing what you found

## Easy

The scanner's findings live in a database on your computer. A report is a copy
for somebody else: a colleague, a ticket, or a build server.

Before a letter leaves the house, two things happen to it:

- **Secrets are blacked out.** Findings quote real traffic, and real traffic
  contains passwords and login cookies.
- **Everything is wrapped.** Some of the text was written by the website you
  tested. If that text says `<script>`, the report must show those letters, not
  run them.

In CI nobody watches a screen. There, `ouroboros headless` listens while your
tests run, writes the report, and answers one question with its exit status: may
this build pass?

## Medium

### One model, four formats

```text
store.ListFindings ──► report.New ──► Report ──► HTML      for people
                       │                    ├──► Markdown  for tickets
                       │ drop false         ├──► SARIF     for code scanning
                       │ positives, redact, └──► JSON      for scripts
                       │ clean, sort
```

`report.New` does the dangerous part once. A format can only see findings that
are already redacted, so a new format cannot forget it.

### Where reports come from

| Place | What is written |
|---|---|
| `e` in the Issues workspace | The issues shown right now, so the filter chooses them |
| `headless --report-out FILE` | All findings in the database |

The extension chooses the format. Headless checks file names and folders
*before* the run. Learning after ten minutes of tests that `reprot/` doesn't
exist would waste the run.

### The build gate

`--fail-on medium` returns status 1 if a finding of medium severity or higher
exists that nobody marked as a false positive. Status 2 means the command itself
was wrong.

## In depth

### SARIF for a tool without source files

SARIF was made for tools that read source code: every result has a file and a
line. A proxy has URLs. Reading GitHub's rules turned up three traps:

1. **Locations.** Paths are taken as relative to the repository, and an absolute
   URI with another scheme than the checkout's (`file://`) gets the whole upload
   rejected. So `https://shop.test:8443/orders` becomes `shop.test_8443/orders`.
   The colon has to go, because `shop.test:8443` would parse as a scheme. The
   real URL is in the message.
2. **Severity.** GitHub reads it from the *rule*, not from the result. Our check
   `cookie-flags` reports session cookies as low and others as info. With one
   rule, the first result would decide for all. So the severity is part of the
   rule ID: `cookie-flags/low` and `cookie-flags/info`.
3. **Identity.** Without a fingerprint, every run would open new alerts. Ours is a
   hash of check, host and path, the same key the database uses to recognise a
   repeated finding.

The output is valid according to the official JSON schema. A schema does not
know GitHub's extra rules, so `TestSARIFMeetsCodeScanningRules` checks those.

### Removing credentials

There is no perfect way, because a password can look like any word. The
question is which mistake is worse. A report that hides a harmless value is a
nuisance; one that leaks a session is an incident. So the rules lean towards
hiding:

| Rule | Example |
|---|---|
| By position | `Authorization:`, `Cookie:`, user info in URLs |
| By name | `token=`, `password:`, `?code=` |
| By shape | JWTs, private keys, AWS and GitHub keys, 32 or more random characters |

UUIDs stay, because they usually name a record, and the report needs them to be
useful. Cookie *names* stay for the same reason.

Order matters. A secret in a URL in a query parameter in a sentence is still a
secret, so redaction calls itself for nested URLs. `FuzzRedact` feeds it random
text to show that this always ends and that text in front of a password cannot
hide it.

### Text written by an attacker

Cookie names, URLs and error messages come from the server under test, which may
be hostile.

- **HTML:** `html/template` escapes by context. As a second line of defence, the
  page has a Content-Security-Policy that forbids scripts and every request.
- **Markdown:** evidence goes into a code block whose fence is longer than any
  run of backticks inside it, so it cannot break out. `@name` is broken up, or a
  cookie called `@everyone` would notify people when you paste the report.
- **Everywhere:** control characters and characters that reverse the reading
  direction are removed.

### A race between you and the scanner

The Issues list refreshes while you read it. If a worse finding arrives, it is
inserted at the top, and every row moves down. With a cursor that is just a
number, pressing `x` at that moment marks the *wrong* issue as a false positive.
The view now remembers the ID of the selected issue, not its position
(`TestTriageHitsTheSelectedIssue`). No lock would have helped: the data was
always consistent, only its meaning had changed.

### Tests to know

| Test | Protects |
|---|---|
| `TestEveryFormatHidesSecretsAndEscapes` | One hostile set of findings, all four formats |
| `TestRedact` | What is removed, and also what must stay readable |
| `TestHeadlessWritesReports` | Real traffic, real proxy, exit status and file |
| `TestReportFlagsAreCheckedBeforeTheRun` | Mistakes are found at the start |

### Interview questions

**How would you put a security tool into CI without annoying everybody?**
A threshold instead of "any finding", a way to mark false positives, stable
identities so that old findings don't come back as new ones, and output where
developers already look.

**Why redact in the model and not in the templates?**
Four templates are four chances to forget it. After `New` there is nothing left
to leak.

**How do you know your redaction works?**
I don't, completely, and the README says so. I test known shapes, test that
useful text survives, and fuzz it. The scanner also shortens secrets before they
are stored, so the report is the second barrier, not the only one.
