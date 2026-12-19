# Exposure Orbit · Verification record

The final service passed all **32 public checks**. The team's own Stage 4 review still recorded a latency failure. The table separates both results so each can be traced to the code and the BAND room.

## Public suites

The 19 December 2026 verification used a fresh local clone at `40d1598` and the [organizer's harness at eaa253c](https://github.com/band-ai/starfield-buildathon-2026/tree/eaa253c6a54a2c5bb65bc094519f5508f76f1979). Docker ran each service in isolation with 2 vCPU, 3 GiB of memory and no outbound network at runtime. Each row represents a separate build. A later folder must also pass the earlier suites.

| Build and run | Implementation | Suite 1 | Suite 2 | Suite 3 | Suite 4 | Total | Planner verdict |
|---|---|---:|---:|---:|---:|---:|---|
| [Stage 1](../stage-1/RUN.md) | `9dfb0d9` | 8/8 | — | — | — | 8/8 | PASS |
| [Stage 2](../stage-2/RUN.md) | `6bbccfe` | 8/8 | 12/12 | — | — | 20/20 | PASS |
| [Stage 3](../stage-3/RUN.md) | `0257f6e` | 8/8 | 12/12 | 6/6 | — | 26/26 | FAIL |
| [Stage 4](../stage-4/RUN.md) | `83904ac` | 8/8 | 12/12 | 6/6 | 6/6 | 32/32 | FAIL |

The harness recognized all four folders. Every applicable suite had zero failures, errors and skips. The organizers evaluate additional checks and simulated quarters separately.

## Where public checks stopped

**Stage 3.** A Wren dependency cycle involved 30 packages, 72 releases per package and 29 available slots. Finding the correct empty plan took 2.7201 seconds against a one-second limit. The Stage 3 folder stayed frozen. Checker measured 0.040 seconds for the same case in the Stage 4 copy.

**Stage 4.** After a live advisory range change, 26 of 50 concurrent historical summary requests exceeded one second. The peak reached 1.331 seconds. All 50 responses returned the expected counts and risk. This was an additional loopback test without enforced container limits. The exact reproduction appears in Checker's message beginning with ID `e8268ca9` in [the full BAND export](../room.json). It adds an edit to the [latency fixture](../stage-4/test_latency.py) immediately before releasing the readers.

**Runtime incident.** After the Stage 4 dispatch, an external Codex assistant corrected the launch configuration for Builder and Checker with participant approval. Builder resumed the original queued handoff after about 34 minutes. There was one participant dispatch for the stage. The intervention interrupted autonomy and its scoring impact is unknown.

## Trace the work

The [three mandates](../mandates/) describe the roles. The [room export](../room.json) contains four participant assignments, 12 Builder revisions and 12 corresponding Checker verdicts. The [usage export](../usage.json) records model consumption across the three agent sessions.

Compare the two Stage 4 corrections locally from the result repository.

```bash
git diff --stat 1acc312 e11b934 -- stage-4
git diff --stat e11b934 83904ac -- stage-4
git log --reverse --oneline -- stage-1 stage-2 stage-3 stage-4
```

For each hash, search the full room export for the Builder handoff and Checker verdict. The [historical query comparisons](../stage-4/test_moments.py), [plan oracle](../stage-4/test_oracle.py) and [loss examples](../stage-4/test_loss.py) provide smaller entry points into the implementation.

## Repeat the public checks

Follow the [participant guide](https://github.com/band-ai/starfield-buildathon-2026/blob/eaa253c6a54a2c5bb65bc094519f5508f76f1979/docs/participant-guide.md#prepare) to prepare the official harness. With the organizer checkout and this repository side by side, run these commands from the organizer checkout in Linux or WSL. Choose a new output directory on each run.

```bash
python -X utf8 -m harness check ../exposure-orbit --track exposure
python -X utf8 -m harness run --track exposure --repo ../exposure-orbit --all --mode isolated --out ../orbit-check-01
```

The first command checks packaging. The second builds the services and produces a summary plus one report per stage. For a hands-on check of the final service, try the [dashboard walkthrough](dashboard.md).
