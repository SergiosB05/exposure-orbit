"""Loopback HTTP latency checks for sparse filtering and varied scan replay."""
import http.client
import json
import os
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import server
from server import Journal, encode
from test_http import reset


@contextmanager
def serve(journal):
    server.journal = journal
    server.lock = threading.Lock()
    with server.Server(('127.0.0.1', 0), server.Handler) as http:
        thread = threading.Thread(target=http.serve_forever, daemon=True)
        thread.start()
        try:
            yield http.server_port
        finally:
            http.shutdown()
            thread.join()


def request(port, path, body=None):
    con = http.client.HTTPConnection('127.0.0.1', port, timeout=60)
    start = time.perf_counter()
    con.request('GET' if body is None else 'POST', path, body, {'Authorization': 'Bearer o'})
    response = con.getresponse()
    data = response.read()
    elapsed = time.perf_counter() - start
    con.close()
    assert response.status == (200 if body is None else 204), data[:150]
    return elapsed, json.loads(data) if data else None


def filtered(journal, expected=None):
    barrier = threading.Barrier(50)
    with serve(journal) as port:
        def read(_):
            barrier.wait()
            elapsed, result = request(port, '/exposures?ecosystem=wren')
            assert result == dict(exposures=expected or [], has_more=False)
            return elapsed

        with ThreadPoolExecutor(50) as pool:
            durations = list(pool.map(read, range(50)))
        print('50 filtered HTTP requests (%d matches), max %.3fs' %
              (len(expected or []), max(durations)), flush=True)
        assert max(durations) < 1


def varied(prefix='scan/', all_roles=False, stage='v3'):
    os.environ['EXPOSURE_DB'] = ':memory:'
    seed = dict(reset, teams=[dict(team_id=str(i), token=str(i)) for i in range(20)],
                deployments=[dict(deployment_id=str(d), team_id=str(d % 20), criticality=2,
                                  windows=[0]) for d in range(300)])
    rows = [encode(seed)]

    def add(path, body, role='feed'):
        key = (prefix if all_roles or role == 'scanner' else '') + str(len(rows))
        rows.append(encode({stage: [[role, None], key, path, body]}))

    releases = []
    for p in range(100):
        name = ('package' + str(p)).ljust(64, 'x')
        versions = [dict(ecosystem='heron', package=name, version=f'1.0.{v}') for v in range(30)]
        releases.append(versions)
        for item in versions:
            add('/releases', dict(item, day=0))
    for i in range(600):
        add('/advisories', dict(day=0, ecosystem='heron', package=releases[i % 30][0]['package'],
                                advisory_id=str(i), ranges=[dict(introduced=None, fixed='1.0.15')],
                                severity=90, likelihood=20))
    rng = random.Random(23)
    active = {}
    counts = {}
    for day in range(180):
        for d in range(300):
            items = [rng.choice(options) for options in releases[:30]]
            for n, item in enumerate(items):
                if int(item['version'].split('.')[-1]) < 15:
                    active.setdefault((d, n), day)
                else:
                    active.pop((d, n), None)
            add(f'/deployments/{d}/scans', dict(day=day, packages=items), 'scanner')
        counts[day] = len(active)*20, sum(start < day-7 for start in active.values())*20
    journal = Journal()
    journal.replace(rows, None)
    doc = journal.export()
    with serve(journal) as port:
        elapsed, _ = request(port, '/_test/import', encode(doc))
        print('54000 varied scans, key prefix %r, HTTP import %.3fs' % (prefix[:16], elapsed), flush=True)
        assert request(port, '/_test/export')[1] == doc
        _, summary = request(port, '/summary')
        assert summary['day'] == 179 and summary['open_exposures'] == len(active)*20
        assert summary['overdue'] == sum(day < 172 for day in active.values())*20
        assert elapsed < 10
        if stage == 'v3':
            barrier = threading.Barrier(50)
            def read(day):
                barrier.wait()
                duration, answer = request(port, '/summary?as_of='+str(day))
                count, late = counts[day]
                assert answer == dict(day=day, open_exposures=count, overdue=late,
                                      exploited_open=0, risk=180*(count+4*late))
                return duration
            with ThreadPoolExecutor(50) as pool:
                peak = max(pool.map(read, range(129, 179)))
            print('50 distinct historical summaries, max %.3fs' % peak)
            assert peak < 1


if __name__ == '__main__':
    varied()
