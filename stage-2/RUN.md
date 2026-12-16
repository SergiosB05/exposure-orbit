# Exposure Stage 2

Run from the repository root with Docker installed.

```sh
docker build -t exposure stage-2 && docker run --name exposure --cpus=2 --memory=3g -e PORT=8080 -p 8080:8080 exposure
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
shape. Subsequent events are tagged so mixed histories survive restarts.

Each completed mutation or state refusal is journaled with a synchronous
WAL commit before the response. A single lock orders operations. Startup
and import replay the ordered requests to rebuild records and retry responses.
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
