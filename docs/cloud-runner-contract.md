# Cloud ART runner handoff

The deployment keeps asset records, policy, evidence validation and scoring in
the product. The same-host ART worker runs the existing pinned Iris benchmark
in a container with `network_mode: none`. Only the product and ART worker mount
the dedicated `/jobs` volume. They run as uid 10001. The product alone mounts
the persistent SQLite volume. Caddy is the only service with a published port.

## Version 1 spool

One flat namespace with lowercase UUIDv4 identifiers generated on the product
server. The product publishes an empty `<uuid>.request` marker. The worker
claims the request atomically by renaming it to `<uuid>.running`. The worker
only processes these fixed UUID markers and runs one fixed benchmark at a time.

The product publishes an empty `<uuid>.cancel` marker to request cancellation.
The worker checks cancellation before launch and during execution, terminates
the fixed child when cancelled, and clears the active marker. The cancellation
marker remains until retention cleanup. Product state treats cancellation as
terminal before evidence is imported.

The worker writes the existing benchmark evidence contract payload to a
temporary file in the spool and atomically replaces `<uuid>.result.json`.
Both COMPLETED and ERROR use the versioned benchmark envelope. Completion
removes the active marker. A worker restart returns abandoned active jobs
to the queue unless cancelled or a result is already available. Update a
`.worker-ready` marker periodically so the product can detect an idle or busy
worker. Only completed, valid envelopes are eligible for product scoring.

The product owns browser access and acceptance of results. An ART job has no
request body, target URI, model, input path, executable, provider choice or
credentials. The product uses one fixed local Iris asset registered under
`benchmark_local`. Browser-visible progress states describe queueing,
execution, completion, logical cancellation or error.

Caddy authenticates the product interface before reverse proxying. The product
and API ports stay on private networks. The preview fixture for remote
inference is a fixed benign response-format check with one approved
server-side Nebius model. Its gateway is optional and receives a server-side
key only. Browser-controlled prompts, hosts and model IDs are excluded.
