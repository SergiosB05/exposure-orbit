# Exposure Orbit

**Starfield Labs Dark Factory Hackathon · Exposure track**

Three services run a vulnerable library. Only one can be upgraded today. **Which upgrade should the team make, and how will it know the risk has actually fallen?**

Exposure Orbit helps operations teams make that decision. It matches deployment scans to software advisories, tracks deadlines and accepted risks, and recommends upgrades within the available maintenance slots. A planned upgrade can fail, so the service waits for a scan to confirm what changed.

[Try the dashboard](docs/dashboard.md) · [Review the evidence](docs/verification.md) · [Meet the agents](FACTORY.md) · [Open Stage 4](stage-4/)

![Exposure Orbit on day 8 of the sample fleet, with six open exposures across three services](docs/fleet-desktop.png)

*Day 8 in the [sample fleet](docs/dashboard.md). The plan selects the checkout API. Once a scan confirms the upgrade, open exposures fall from six to four and fleet risk falls from 49,150 to 23,900.* [Mobile view](docs/fleet-mobile.png)

## Why I entered

I’m Sergios Bexis, a student in the Department of Computer Engineering and Informatics (CEID) at the University of Patras, Greece. I entered the Exposure track as a solo participant. My goal was to build a competitive entry while giving the agents enough structure to work together without waiting for me to direct each change.

I gave the team one assignment per stage in the Exposure Orbit room on BAND. Orbit Planner translated the requirements into acceptance criteria, Orbit Builder implemented the service and Orbit Checker tested each committed revision. When a review failed, the agents had to identify the problem, decide what to change and verify the next revision.

That process had a limit. In Stage 4, Builder could not start. I approved an external repair to the launch configuration and asked that the interruption be documented. The [factory account](FACTORY.md) explains how work resumed and why the final internal verdict remained FAIL.

## What the service optimizes

The objective is to reduce the risk accumulated across a simulated quarter while respecting maintenance windows, dependencies and the daily upgrade budget. Fixing the most severe advisory first can leave another exposure open unnecessarily. In the [one-slot example](stage-4/test_loss.py), version 2 fixes one advisory and version 3 fixes both. Choosing version 3 immediately saves a day of exposure.

## Run the final build

For a populated dashboard, start with the [walkthrough](docs/dashboard.md). It creates a disposable container, loads the three services pictured above and takes you from the first scan to a verified upgrade.

For an empty instance, run these commands from the repository root with Docker running and port 8080 free. Stage 4 includes the earlier stages' functionality and runs independently.

```sh
docker build -t exposure stage-4
docker run --name exposure --cpus=2 --memory=3g -e PORT=8080 -p 127.0.0.1:8080:8080 exposure
```

Wait for [health](http://127.0.0.1:8080/health) to return HTTP 200. Initialize the fleet with `POST /_test/reset` as specified in Stage 1, section 4. **Reset replaces existing data.** Open the [dashboard](http://127.0.0.1:8080/dashboard), enter the operations token from that request and choose **Open fleet**.

The service uses Python and SQLite. Restarting the same container preserves its database. Removing it discards the writable layer. See [Stage 4 run instructions](stage-4/RUN.md) for recovery, state transfer and test commands.

## Results by stage

Each folder is a standalone build. Start with [Stage 4](stage-4/) for the complete service. To follow the implementation as the requirements changed, read the rows in order. The public counts come from a clean local clone tested in isolated Docker on 19 December 2026. Each row includes the earlier suites required for that folder. The internal verdict also covers tests the agents designed.

| Run instructions | What changed | Final revision | Public checks | Internal verdict |
|---|---|---|---:|---|
| [Stage 1](stage-1/RUN.md) | Releases, scans, exposure tracking and patch plans | `9dfb0d9` | 8/8 | PASS |
| [Stage 2](stage-2/RUN.md) | Ecosystems, maintenance restrictions and dashboard | `6bbccfe` | 20/20 | PASS |
| [Stage 3](stage-3/RUN.md) | Dependency-aware upgrades and historical reads | `0257f6e` | 26/26 | FAIL |
| [Stage 4](stage-4/RUN.md) | Advisory revisions, late scans and risk acceptance | `83904ac` | 32/32 | FAIL |

## Known limits

- **Stage 3.** A dependency cycle took 2.7201 seconds to resolve against a one-second limit. The Stage 4 copy reduced that case to 0.040 seconds. The original Stage 3 folder remains unchanged.
- **Stage 4.** After a live advisory edit, all 50 historical summaries returned correct values, but 26 exceeded one second. The peak was 1.331 seconds. The team recorded FAIL even though the public suite passed.

These additional timing tests ran locally without enforced container limits. The organizers determine the final score using additional tests and held quarters.

## Review the evidence

| Question | Where to look |
|---|---|
| How did the agents divide the work? | [Factory design](FACTORY.md) and [role mandates](mandates/) |
| What changed after review? | [Verification record](docs/verification.md) and the [full BAND session](room.json), searchable by commit hash |
| How much model usage did the run require? | [Usage export](usage.json) across three agent sessions |
| How does the service reconstruct the past? | [Request journal](stage-4/server.py), [historical queries](stage-4/history.py) and [replay tests](stage-4/test_moments.py) |

*Writing credit. Codex drafted this account in English from Sergios Bexis’s statements in Greek and the recorded work of the Orbit agents.*
