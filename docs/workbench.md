# Inventory and observation workbench

Inventory filters use parameterized literal substring comparisons and exact
type/environment values before applying pagination. History filters read saved
asset names and saved failed/unknown counts, including for deleted assets.
Exports preserve the applied inventory filters and explicitly expose paging.

```mermaid
flowchart LR
    Snapshot["One SQLite read transaction"] --> Inventory["Current inventory"]
    Snapshot --> History["All saved observations"]
    Inventory --> Latest["Latest observation per current asset"]
    History --> Latest
    Latest --> Counts["Separate passed, failed, and unknown totals"]
    Inventory --> Unscanned["Explicit count of assets without scans"]
    History --> Total["Historical total includes deleted assets"]
```

`GET /overview` counts all current inventory and groups it by type/environment.
Only the latest saved observation for each current asset contributes to its
finding/unknown asset counts and check totals. Older observations cannot inflate
those counts. Assets without scans are reported separately, while the historical
scan total includes retained observations for deleted inventory.

The overview reads a single database snapshot and does not run configuration
checks. An edited asset can have an older saved observation: these counts are
historical declarations, not a current security score or a live assessment.

## Comparing observations

`GET /scans/{target_id}/comparison?baseline_id={baseline_id}` compares explicit
baseline and target selections for the same asset and policy/rule set. A mismatch
returns `409`; missing observations return `404`. The caller chooses direction,
so reversing the IDs reverses deltas. Self-comparison returns no differences.

```mermaid
flowchart LR
    Baseline["Saved baseline"] --> Compatible{"Same asset, policy, and rules?"}
    Target["Saved target"] --> Compatible
    Compatible -->|"No"| Reject["409 incompatible observations"]
    Compatible -->|"Yes"| Compare["Compare statuses, evidence, and snapshot metadata"]
    Compare --> Changes["Explicit unknown transitions and separate count deltas"]
```

No live inventory or rule evaluator is used; comparisons remain available after
inventory deletion. Unknown-to-pass transitions are visible as status changes,
not certified remediation. All rules are returned, including unchanged rules;
metadata differences exclude generated asset identity/creation fields.
