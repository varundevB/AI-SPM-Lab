# Local dashboard

The `/` route serves the dashboard document, while `/static` exposes only the
public web directory. A restrictive document policy allows scripts, styles and
API connections from the same origin. The UI has no build step, external fonts,
or third-party runtime scripts. API documentation remains available at `/docs`.

```mermaid
flowchart LR
    User["Local workspace user"] --> UI["Dashboard document and local assets"]
    UI --> Inventory["Inventory CRUD and declared controls"]
    Inventory --> Checks["Current checks without saving"]
    Inventory --> Save["Save observation"]
    Save --> History["Persisted scan history"]
    History --> Evidence["Stored checks, findings, and remediation"]
    Evidence --> Reports["Downloads for that same saved scan"]
    UI --> Lab["Separately labelled synthetic toy evaluations"]
```

Both lists request one lookahead record to determine whether another page is
available, and display ten records per page. No unverified global total is shown.
History filters use the original asset UUID from a saved observation, so retained
history can be accessed after inventory deletion. Opening a saved scan uses its
stored snapshot; current declarations and saved evidence are clearly labelled.

Security controls preserve nullable flags and nullable permission lists. The
known-grants checkbox distinguishes an unknown list from a known empty list.
Editing repopulates every supported field and preserves unchanged comma-bearing
tags. Current checks have no report links; saving or opening a scan exposes links
for its exact observation UUID.

All dynamic names, messages, and evidence are inserted through text nodes.
List and detail requests have generation counters, so an older response cannot
replace a more recent selection or page. Mutating actions disable their button
while pending. Failed list requests clear stale rows and expose retry controls;
successful retries clear their own error message. Inventory deletion requires
confirmation and preserves saved evidence.

The synthetic lab always identifies its simulator-only scope and reports attack
violations separately from benign utility. It does not imply that an inventoried
model has been evaluated. This is still an unauthenticated local development
application, intended to bind to loopback.

The comparison panel pins an explicitly opened saved observation as a baseline.
Opening another scan of the same asset enables comparison; another asset disables
it with an explanation. Results show every rule's before/after status and
evidence, separate count deltas, and snapshot metadata changes. Clearing the
baseline or changing the open evidence invalidates in-flight comparison results.
