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
