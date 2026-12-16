# Exposure Stage 1

Run from the repository root with Docker installed.

```sh
docker build -t exposure stage-1 && docker run --name exposure --cpus=2 --memory=3g -e PORT=8080 -p 8080:8080 exposure
```

Check readiness at `GET http://localhost:8080/health`. Initialize with
`POST /_test/reset`. The service uses Python's standard library and SQLite
and requires no outbound connections. Restart the same container with
`docker restart exposure` to retain its database. Removing the container
discards its writable layer.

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
The planner fills remaining slots with eligible fixes even at zero weight.

For local tests use Python 3.13 from this directory and run
`python -B test_http.py`. Tests use a temporary database and a loopback port.
Run `python -B test_scale.py` for the large single-package planning benchmark.
