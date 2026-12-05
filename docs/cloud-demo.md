# Cloud-only hackathon demonstration

## Architecture

Start with Ubuntu 24.04 LTS, x86-64, in `eu-north-1`. Run Compose on a
single instance. Build the two images from signed-in GitHub checkouts pinned
to approved commits. Use a read-only deploy key for the private testbed
checkout and keep the key on the host. The build context excludes host keys,
environment secrets, data and caches.

| Component | Placement and access |
| --- | --- |
| Caddy | Public HTTPS on TCP 443. Authenticates every product path with a bcrypt password hash supplied at launch. Let’s Encrypt uses the short-lived ACME profile over TCP 443. Use an owned hostname or an approved stable public IPv4 address. |
| Product UI, API and scoring | One private FastAPI service on an internal network shared with Caddy. Persistent SQLite volume and a separate ART spool. Cloud mode checks browser origins before mutations. |
| ART | Non-root CPU worker with no network. The fixed Iris runner reads its spool only, evaluates one job at a time and publishes measured evidence. |
| Nebius format check | Optional fixed, single-request readiness check. Only enable after verifying the server-side inference key, the selected model and outbound controls. This check covers response format. |
| Other application scenarios and supply chain tools | Unassessed in this deployment slice. |

The browser starts only the registered Iris benchmark. It can disconnect
while the worker runs, and the product collects results independently.
The dashboard reopens the latest job and provides a link to the saved
assessment. The API can cancel queued or running work. Scoring stays in
the product. The benchmark remains labelled BENCHMARK.

Use a single public IPv4 address and a private
administration path or SSH restricted to an administrator's source IP.
Use IMDSv2 with a hop limit of 1 for the initial Ubuntu cloud-init boot.
Keep instance IAM credentials absent. Disable the metadata endpoint after
verifying administrator access and before starting workloads. Keep databases, supervisors,
worker APIs and container sockets private. Restrict host ingress to 443
and any approved administrator source. The ART sandbox has no route to
the instance metadata service, GitHub or external model providers.

Before running optional inference, verify a deny-by-default outbound rule for
the inference container that permits only TLS to the resolved Nebius API
addresses and approved DNS. Enforce hostname verification in the client.
Approve the model and a fixed trial request budget. Treat failed responses,
timeouts or unavailable credentials as unavailable evidence. The other
containers retain their own network boundaries.

## Stockholm costs

On-demand Linux USD estimates before tax, based on AWS published EC2 rates
and the account's regional EBS price query. Published public IPv4 is
$0.005/hour. The estimate assumes 50 GB of single-AZ gp3 at $0.0836/GB-month,
baseline gp3 performance, one public address, Standard CPU-credit mode and
no chargeable network usage. AWS tool pricing and quotas are account-specific.
The calculation excludes optional snapshots, DNS registration, Nebius
inference and data transfer above the applicable allowance.

| Instance | vCPUs / RAM | Compute rate | 72 hours with full teardown | 730 hours |
| --- | --- | ---: | ---: | ---: |
| m7i-flex.large (Free plan eligible) | 2 / 8 GiB | $0.10175/h | $8.10 | $82.11 |
| t3.large (Paid plan reference) | 2 / 8 GiB | $0.0864/h | $6.99 | $70.90 |
| t3.xlarge (Paid plan reference) | 4 / 16 GiB | $0.1728/h | $13.21 | $133.97 |

The 72-hour estimate assumes disk and address are released at teardown.
With compute stopped, a retained 50 GB volume costs $4.18 per month and
a retained public IPv4 adds about $3.65 per 730 hours. Keep stop time
and teardown time distinct in the demo plan.

The current candidate is **m7i-flex.large**. The account reports an active
Free plan with approximately $120 remaining and a plan end date of June 3,
2027. EC2 reports m7i-flex.large as Free Tier eligible and offers it in all
three Stockholm availability zones. AWS lists gp3 as an eligible volume type
for the Free Tier. The balance and date describe the plan. The credit
detail page can confirm individual credit expiry and eligible services.
AWS documents an EC2 IPv4 Free Tier allowance. Keep the address charge in
the estimate until coverage for the demo is confirmed. Both original T3 sizes require Paid plan access. One offline
ART job, SQLite and remote inference need only a CPU instance. The account
reports 16 standard On-Demand vCPUs with no pending or running instances and
five Elastic IPs allowed with none allocated. Launch capacity remains
deployment-time dependent.

Sources: [AWS EC2 Stockholm Linux price list](https://b0.p.awsstatic.com/pricing/2.0/meteredUnitMaps/ec2/USD/current/ec2-ondemand-without-sec-sel/EU%20(Stockholm)/Linux/index.json),
[AWS EBS](https://aws.amazon.com/ebs/pricing/),
[AWS public IPv4 pricing](https://aws.amazon.com/vpc/pricing/),
[AWS EC2 IPv4 Free Tier allowance](https://docs.aws.amazon.com/vpc/latest/userguide/),
[AWS EC2 Free Tier eligibility](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-free-tier-usage.html),
[Let’s Encrypt IP certificates](https://letsencrypt.org/2026/01/15/6day-and-ip-general-availability/),
[Nebius API](https://docs.tokenfactory.nebius.com/quickstart).

## Approval and lifecycle

1. Confirm the AWS credit amount, expiration and eligible billing line items
   under Billing → Credits. Confirm the approved public address or hostname,
   runtime window, estimated cost, and publication of the deployment branches.
2. Before launch, configure an AWS Budget covering the demonstration resources
   with actual and forecast notifications. Confirm the alert recipient and
   ensure that post-credit and gross-cost settings match what the owner wants
   to monitor. Alerts report spend and the planned teardown controls duration.
3. After approval, create one Ubuntu instance with encrypted gp3, a restricted
   security group and disabled instance metadata. Attach one public IPv4
   address. Point a hostname at it if one is available. Follow the Compose
   runbook to build and start the pinned Git revisions. Validate public ACME
   issuance on the selected address before sharing the link.
4. Verify HTTPS and unauthenticated denial, private network exposure, fixed
   job execution, evidence persistence and restart recovery. Test from a
   remote browser and disconnect the laptop to verify independence.
5. For a pause, stop Compose without removing named volumes and stop EC2.
   On restart, re-check address/DNS and use the same persistent volumes.
   For teardown, take an approved export first, then terminate the instance
   and remove the demo's disks, address and obsolete DNS record as authorised.
   Verify that only intended storage, snapshots and public addresses remain.
