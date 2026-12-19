# Exposure Orbit | How I organized the team

*Writing credit. Codex drafted this account in English from Sergios Bexis’s statements in Greek, the BAND transcript and the verification records. The retrospective includes Codex’s technical assessment.*

As a solo participant, I wanted the agents to work together without getting stuck between assignments. I gave each agent a clear responsibility and a clear point at which to hand the work to someone else. The most useful test of that arrangement came when the public checks passed and the reviewer still had a reason to reject the build.

Across four stages, the agents produced **12 implementation commits and 12 independent reviews**. Stages 1 and 2 met the team's acceptance criteria. Stages 3 and 4 passed all public checks but missed deadlines in additional tests. Stage 4 also required external intervention after dispatch.

## Why these three roles

The competition required at least three distinct seats. I used those three seats to separate implementation, review and the final decision. Builder could choose the implementation but could not approve it. Checker could reject a revision but could not edit the code. Planner had to reconcile the evidence and decide whether to request another correction or close the stage.

The handoff that best illustrates the value of independent review came in Stage 2. Checker kept the workload at 54,000 scans and changed the format of a scanner key. Import time rose above the ten-second deadline. Checker supplied the input, seed and revision, so Builder could reproduce the failure. On the next revision, the same case took 6.589 seconds. Planner had a direct comparison on which to base the decision.

Separate sessions gave Checker room to question Builder’s assumptions. All three agents used the same model, so they could still interpret an ambiguous requirement the same way.

## How the agents collaborated

| Seat | Responsibility | Handoff |
|---|---|---|
| [Orbit Planner](mandates/orbit-planner.md) | Reads the current specification, lists acceptance criteria and coordinates without editing code. | Sends Builder the complete assignment. Only Planner closes the stage. |
| [Orbit Builder](mandates/orbit-builder.md) | Copies the previous frozen folder forward, implements changes in the new folder, tests and commits locally. | Sends Checker the full revision, requirements, evidence and known gaps. |
| [Orbit Checker](mandates/orbit-checker.md) | Confirms the revision and scope, runs the checks independently and looks for uncovered failures. | Mentions both peers in a verdict. A rejection includes a reproduction, expected behavior and observed result. |

I sent one assignment per stage to Planner in the same BAND room. Each stage ended with a final report. The next stage started from a copy of the previous folder, preserving the original implementation and its verdict.

The [room export](room.json) shows 24 direct messages from Planner to Builder, 24 from Builder to Planner and 35 from Builder to Checker. Long assignments occupied multiple messages. Each of the 12 Checker verdicts addressed both peers, tying the findings to the revision under review.

### Design trade-offs

- **Full handoffs.** Repeating the specification took extra context and time. It let Checker independently compare the implementation with the original wording, even when Builder's summary omitted a detail.
- **One writer and serial checks.** This simplified attribution and reduced interference between load tests. It also meant that a long verification could delay the next change.
- **Two correction rounds.** The limit gave the team a clear stopping point. A defect first discovered on the last review remained unresolved, as happened in Stages 3 and 4.

## Recreate the team

Create a fresh BAND Desktop room and a separate, empty Git repository on `main`. Give the seats distinct identities and the same working directory. Orbit used Codex with `gpt-6.3-astra` at medium effort for all three. Start with saved and shared memory empty. Replace the handles in the [mandates](mandates/) with the new team's actual handles. Add all three seats before the first assignment.

1. Keep the mandates independent of the product. For a different project, change the assignment, the acceptance checks and the command that runs them. Retain the review protocol and the distinction between writing code, reviewing it and closing the work.
2. Before dispatch, verify all three accounts can receive real mentions. Load the matching mandate into each seat. Give Planner and Checker read-only access to the result tree. Allow Checker to write evidence outside it. Give Builder write access to the active folder and access to the local commit tool.
3. Address the assignment to Planner once. Include the authorized specification, repository, starting revision if any, allowed folder, required outputs, constraints and acceptance checks. For later stages, copy the previous folder forward and freeze its original. Keep problem-specific language in this assignment so the same mandates work on another project.
4. On both handoffs, send the original job, full specifications, numbered criteria, round and evidence. Builder adds the full commit hash, changed paths, tests and omissions. Request only missing parts from the sender. Ignore duplicates and stale rounds. Wait for `FINAL PART` before acting.
5. Checker mentions both peers in one verdict. Record the revision, commands, observed results, expected behavior, reproduction steps and gaps. Planner checks that the verdict covers Builder's exact revision before deciding whether to close or request corrections.

| Evidence at review | Planner's decision |
|---|---|
| Every criterion verified on the same revision | Close with PASS. |
| Reproducible defect | Group findings into one repair request if a round remains. Otherwise close with FAIL. |
| Missing verification with no demonstrated defect | Resolve the blocker within the available permissions or close with BLOCKED. |

After a repair, rerun previous failures and vary one condition that might expose a related defect. Only Planner posts the final report. Preserve the revision, verdict and unresolved limitations, then stop.

## Local tooling and isolation

The workstation ran Windows, Python 3.13, Git, Docker Desktop and Ubuntu 24.04 under WSL. The product runs without the local MCP tools.

### Replacing the workstation tools

The wrappers were local to this workstation. To reproduce them, register one MCP server named `orbit_stage` over standard input and output for Builder and one for Checker. Pass the respective tool name as the launch argument. Planner needs neither tool.

| Tool | Required checks and operations |
|---|---|
| Builder · `publish_stage()` | Resolve the Git root. Require `main`, the frozen baseline as an ancestor where applicable, and no unrelated changes. Stage only the active folder with `git add --all -- stage-N`. Inspect the staged paths. Commit only that folder and return `git rev-parse HEAD`. |
| Checker · `verify_stage(revision)` | Require a full 40-character hash equal to HEAD and a clean implementation tree. Run the independent command below with the active stage number and a new output directory. Return the exit status, revision, suite counts, claimed stage, highest contiguous stage and report path. Verify HEAD again before accepting the evidence. |

For the final folder, run this from the organizer's checkout in Linux with the harness environment active. Use the actual path to the same working tree as Builder. Under WSL this can be an absolute path under `/mnt/c/`. Choose a fresh output directory for each review.

```sh
python -m harness run --track exposure --repo ../band-work/exposure-orbit --stage 4 --mode isolated --out ../band-work/checks/review-01
```

The isolated environment limits the service to 2 vCPU and 3 GiB with no outbound network at runtime. The additional latency measurements below came from local loopback tests without those enforced limits.

**Rehearsal before a new run.** In a separate practice room and disposable repository, send a small task through all three seats. Confirm that Builder can make one scoped commit, Checker rejects an incorrect hash, the matching hash produces an isolated report and Planner receives the verdict. Check the effective launch arguments and the MCP registry together for duplicate names. A list of installed tools alone missed the Stage 4 startup problem.

## Failure handling and review evidence

Search [room.json](room.json) for a revision prefix and the corresponding Orbit Checker message. Compare the implementation changes with `git diff <earlier> <later> -- stage-N`. The public checks in this table are cumulative for each final folder.

| Stage | Initial → first correction → final | Public checks | Internal verdict | Final report ID prefix |
|---|---|---:|---|---|
| 1 | `0aa8487` → `70cb039` → `9dfb0d9` | 8/8 | PASS | `0ec143bf` |
| 2 | `4b4617e` → `0d5fdf3` → `6bbccfe` | 20/20 | PASS | `1ecc99a2` |
| 3 | `8532f5e` → `b90a371` → `0257f6e` | 26/26 | FAIL | `e7a4978e` |
| 4 | `1acc312` → `e11b934` → `83904ac` | 32/32 | FAIL | `48ee6354` |

**Stage 1 · Check what survives an invalid import.** At `70cb039` all eight public checks passed. Checker packed two compressed streams into one import block and recomputed its checksum. The service returned 204 and reset the summary to day 0. It should have rejected the input with 422 and kept day 5 intact. The final revision passed the reproduction.

**Stage 2 · Keep the load fixed and vary the input.** Checker used 54,000 scans with seed 23 and prefixed scanner keys with `scan/`. Import took 11.115 seconds against a 10-second limit. After Builder revised import handling, the same variant took 6.589 seconds. Four variants finished in 6.320–7.991 seconds with identical re-exports. See [the load fixture](stage-2/test_latency.py) and Checker message IDs beginning `877b0abc` and `ef2cbe12`.

**Stage 3 · Preserve a failed case.** A Wren cycle of 30 packages, 29 available slots and 72 releases per package produced a correct empty plan in 2.7201 seconds against a one-second limit. Stage 3 stayed frozen. Checker timed the same case at 0.040 seconds on the final Stage 4 copy.

| Stage 4 revision | Checker's finding | Outcome |
|---|---|---|
| `1acc312` | After import, the first summary took up to 1.946 seconds. One import took 10.909 seconds against a 10-second limit. | Builder changed how the service reconstructs history. |
| `e11b934` | Previous cases passed. With late scans and changing advisory ranges, 36 of 50 concurrent summaries missed the deadline. The peak was 3.643 seconds. | Builder revised historical lookups and added regression tests. |
| `83904ac` | Earlier cases passed. A live range edit followed by concurrent historical queries produced 26 late responses out of 50, with a peak of 1.331 seconds. | Counts and risk were correct. Planner closed the stage with FAIL. |

**How to reproduce the remaining failure.** Checker message `e8268ca9` records the exact variation on [the Stage 4 latency fixture](stage-4/test_latency.py). It requires an extra edit in a scratch copy. The stock test alone does not include that step.

1. Use Python 3.13.2, loopback HTTP and in-memory SQLite. Run `varied(lag=14, revisions=(45, 90), changing=True)` with seed 23. The fixture covers 20 teams, 300 deployments, 100 packages, 3,000 releases, 600 advisories and 54,000 scans across 180 days.
2. After import, export and the initial summary, amend advisory 0 on day 179 with a range from null to version `1.0.8` and key `edit/0`. Do this immediately before releasing the 50 waiting readers.
3. Request `/summary?as_of=D&known=D` concurrently for days 129 through 178. Check counts and risk for every response. Time each request individually against the one-second limit.

Before the live edit the mixed-delay batch peaked at 0.683 seconds. After the edit all answers were correct, but 26 arrived late. Two more batches after range changes peaked at 1.308 and 1.316 seconds. Checker traced the delay to rebuilding invalidated history under the request lock. A reusable review should time the first concurrent reads after a write, then compare them with repeated reads of the same state.

## Stage 4 intervention

Before Stage 4, an external Codex assistant added an MCP registration named `orbit_stage` for Builder and Checker. Both already defined that name in their startup arguments. The preflight checked the separate registry and missed the collision. Builder failed to start after Planner's handoff.

I approved a repair after dispatch and asked that the interruption be included in the report. I wanted to keep the original assignment and its history together. The external assistant changed both launch paths to the Stage 4 tool. The first restart failed while a duplicate remained. After the assistant removed the duplicate registrations, BAND resumed the existing Builder thread at 18:54:07 Athens time on 17 December with the original three queued messages. I did not dispatch the stage a second time. The organizers have not confirmed how they will assess this intervention.

The interruption lasted about 34 minutes 22 seconds from the last handoff part to Builder's turn start. No one manually edited the implementation during recovery. The room export documents the dispatch and agent work. Local BAND logs provide the runtime diagnosis and restart chronology.

## What I would change

The two internal failures exposed a weakness in the order of testing. In Stage 3 the service found the right answer too late. In Stage 4 the same reads that had met the deadline became slow immediately after a write. By the time Checker isolated those cases, both correction rounds were already spent.

I would keep the independent review and change when the team runs its hardest tests.

1. **Before dispatch, rehearse a complete handoff.** In a separate practice room, start each runtime, check both sources of MCP configuration and confirm that Checker can verify a disposable commit. This would test the startup path that failed in Stage 4.
2. **In the first round, test the limits alongside correctness.** Pair small examples with known answers and large workloads that combine several constraints. Run them under the target CPU and memory limits while Builder still has time to act on the findings.
3. **After each repair, vary the order of operations.** Measure the same reads before a change, immediately afterward and again once the data has been read. Record the slowest response and the count of missed deadlines. In Stage 4, a single average would have hidden how many of the 50 callers waited too long.

## Time, model usage and cost

| Stage | Date in Athens | Dispatch to final report |
|---|---|---:|
| 1 | 16 Dec 2026 | 17 min 41 s |
| 2 | 16 Dec 2026 | 26 min 02 s |
| 3 | 17 Dec 2026 | 24 min 25 s |
| 4 | 17 Dec 2026 | 78 min 18 s |

The rounded intervals add up to **2 h 26 min 26 s**, including the Stage 4 interruption. The guide counts pauses between stages in a shared room. The first and last agent text messages span **27 h 49 min** from 13:48:08 UTC on 16 December to 17:37:19 UTC on 17 December. Including non-text agent events gives 27 h 49 min 35 s. The organizers determine the official duration.

The official [usage export](usage.json) counted three Codex sessions on `gpt-6.3-astra` at medium effort.

| Usage category | Tokens |
|---|---:|
| Fresh input | 2,151,186 |
| Cache reads | 76,854,313 |
| Cache writes | 0 |
| Output | 167,377 |

The export aggregates the three sessions. No verified monetary charge or per-handoff cost was available. The token counts are the measured consumption for the run.

## What the loss measurements show

The [two 90-day examples](stage-4/test_loss.py) isolate a decision the planner makes with one upgrade slot. One deployment runs version 1. Two advisories affect that version. Version 2 fixes the more severe advisory, while version 3 fixes both. The starting policy takes two days to reach version 3. Orbit selects it on the first day.

| Severity of the second advisory | Starting policy loss | Orbit loss |
|---:|---:|---:|
| 40 | 80 | 0 |
| 89 | 178 | 0 |

These deterministic examples measure the cost of leaving a second exposure open for one extra day. Both use a single package and open maintenance windows every day. They cannot establish how the policy performs across the organizers’ held quarters.
