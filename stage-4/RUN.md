# Exposure Stage 4

Run from the repository root with Docker installed.

```sh
docker build -t exposure stage-4 && docker run --name exposure --cpus=2 --memory=3g -e PORT=8080 -p 8080:8080 exposure
```

Check readiness at `GET http://localhost:8080/health`. Initialize with
`POST /_test/reset`. The service uses Python's standard library and SQLite
and requires no outbound connections. Restart the same container with
`docker restart exposure` to retain its database. Removing the container
discards its writable layer.

Visit `http://localhost:8080/dashboard`, enter the operations token and
choose **Open fleet**. Refresh retains the ecosystem selection. The dashboard
uses only the local API and has no external assets.

Import a predecessor or current export with `POST /_test/import`. Unmarked
journal events replay as plain packages with the original Stage 1 response
shape. Stage 2 events keep their ecosystems and original release responses.
For a Stage 2 import, the last accepted predecessor day sets the earliest
available historical day. Stage 3 records keep any earlier history, while
the last Stage 3 day sets the minimum scan date and knowledge cutoff.
Native events use a separate Stage 4 marker, so
mixed histories and their original retry responses survive restart.

Use `?as_of=7` on summary, deployment and exposure reads for end-of-day
state. Each deployment keeps its ordered scan and metadata records.
Use `?as_of=7&known=9` on summary and exposures to exclude scans received
after the watermark first passed day 9 and flags learned after day 9.
Without that cutoff the view includes all corrections. Only scans can arrive
late, by up to 14 days. They return the current deployment and never move the
watermark backward. The service merges scans and revisions in day order,
breaking ties by acceptance order. A severity change recalculates deadlines
from the continuous opening day. Acceptance suppresses overdue status and
risk until the inclusive end day, including after reopening. The dashboard
shows acceptance below the identifier and keeps the exploited, overdue,
open priority in the state field. Requirement paths follow installed edges regardless of range
satisfaction. A rootless cycle has no top-level source.

Each completed mutation or state refusal is journaled with a synchronous
WAL commit before the response. A single lock orders operations. Startup
and import replay the ordered requests to rebuild records and retry responses.
Imported blocks are stored compressed in SQLite. New events append individually.
Export includes compressed journal blocks and a SHA-256 integrity check.
Treat exports as sensitive because the journal contains tokens. Restrict
access to the test endpoints to trusted callers.

The planner ranks fixing releases by remaining severity and exploitation,
including newly introduced exposures. It prioritizes net risk reduction
scaled by criticality and days to the next window. This estimate omits
overdue multipliers. The summary uses exact deadlines and multipliers.
Frozen deployments and yanked targets are excluded. Nonplain upgrades
share slots by target. Any deployment that can use a purchased target to
close an exposure can join that group without another slot.
Where dependencies exist, the planner searches for compatible upgrades
whenever a candidate breaks an incoming or outgoing constraint. It branches
on required supporting changes, tests the simultaneous result, and revisits
candidates after new shared targets become available. Equivalent versions
are grouped by advisory coverage, outgoing edges and incoming range boundaries.
The search narrows version masks in both directions and remembers failed
combinations of remaining masks and slot budget. It can be exponential for adversarial dependency graphs.
The planner fills remaining slots with eligible fixes even at zero weight.

For local tests use Python 3.13 from this directory and run
`python -B test_http.py`. Tests use a temporary database and a loopback port.
Run `python -B test_scale.py` for the large single-package planning benchmark.
It also runs 50 synchronized HTTP clients against empty and sparse filters.
Run `python -B test_latency.py` for a 180-day import with 54,000 randomized
scans. These timing checks use loopback HTTP and in-memory SQLite.

Run `python -B test_stage2.py` for ecosystem and transfer checks with
the frozen sibling directory. For the optional browser test install
Playwright for Node and WebKit, then run `python -B test_browser.py`.
This uses a temporary local server with 60 exposures. Browser test
dependencies are separate from the service image.

Run `python -B test_branching.py` for branching dependency chains, tight
budgets, cycles and 50 historical pages with 20 top-level sources per row.
Run `python -B test_varied.py` for cycles with different installed versions
and release ranges, 15,000 distinct scans, and randomized graph comparisons.
Planning compares ranges by the released versions they admit. Before searching
tight budgets it counts transitive dependencies that must also move, crediting
eligible previously purchased shared targets.
History uses one bit per release to find installed parents and traces only
the requested packages back to their roots. Each historical index caches
up to 1,024 scan details and 4,096 root lists. New releases trigger a graph
rebuild on the next historical exposure query.

Run `python -B test_stage3.py` for dependencies, historical reads, Stage 2
migration and restart. Run `python -B test_oracle.py` to enumerate small
graphs, `python -B test_joint_scale.py` to time a 30-package cycle and
`python -B test_loss.py` for two illustrative 90-day comparisons. These
examples measure specific synthetic workloads only.

Run `python -B test_stage4.py` for the frozen Stage 3 migration, abrupt disk
recovery, retry concurrency, amendments, flags, acceptance, and late scans.
Run `python -B test_moments.py` for a comparison against direct event replay.
Run `python -B -c "from test_latency import late_regressions; late_regressions()"`
for 50 concurrent knowledge cutoffs with one-day delays and out-of-order
scans up to 14 days late. Each read reuses the history before the first
omitted scan and merges only the affected tail with advisory changes.
Run `python -B -c "from test_latency import amendment_regressions; amendment_regressions()"`
to time full imports with escaped keys, revisions on one or three days,
changing coverage, the first summary, 50 concurrent historical summaries
and disk recovery. Replay shares version coverage tables between scans.
Each consecutive batch of same-day range edits records every interrupted
exposure so a close and reopen in the batch resets its opening day.
For a large disk-backed import and abrupt restart use
`python -B -c "from test_latency import varied; varied('scan/'+chr(34)+chr(92)+chr(233), True, disk=True)"`.
Run the checks sequentially. The local timing scripts do not impose Docker
CPU or memory limits. The Docker command above applies both limits.
