"""Loopback HTTP latency checks for sparse filtering and varied scan replay."""
import http.client
import json
import os
import random
import threading
import time
import tempfile
import socket
import test_http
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


def varied(prefix='scan/', all_roles=False, stage='v4', disk=False, revisions=(), changing=False, lag=0):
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
    cutoff = 15
    deferred = []
    expected = {}
    for day in range(180):
        if lag == 1 and 129 <= day <= 178:
            counts[day] = len(active)*20, sum(start < day-7 for start in active.values())*20
            add('/deployments/0/changes', dict(day=day+1, criticality=2), 'ops')
        if lag == 14 and day == 129:
            baseline = active.copy()
        batch = []
        installed = {}
        for d in range(300):
            items = [rng.choice(options) for options in releases[:30]]
            for n, item in enumerate(items):
                installed[d, n] = int(item['version'].split('.')[-1])
                if installed[d, n] < cutoff:
                    active.setdefault((d, n), day)
                else:
                    active.pop((d, n), None)
            if lag == 14 and day >= 129:
                batch.append(items)
            else:
                add(f'/deployments/{d}/scans', dict(day=day, packages=items), 'scanner')
        if batch:
            receipt = min(179, day + 1 + (day * 5) % 14)
            deferred.append((receipt, day, batch, installed))
        if day in revisions:
            cutoff = 10 if changing and cutoff == 15 else 15
            for i in range(600):
                add(f'/advisories/{i}/amendments', dict(day=day, ranges=[
                    dict(introduced=str(int(day == 90)), fixed=f'1.0.{cutoff}')]))
            for pair, version in installed.items():
                if version < cutoff:
                    active.setdefault(pair, day)
                else:
                    active.pop(pair, None)
        if day not in counts:
            counts[day] = len(active)*20, sum(start < day-7 for start in active.values())*20
    if deferred:
        assert cutoff == 15 and all(day < 129 for day in revisions)
        for receipt, day, batch, _ in sorted(deferred):
            add('/deployments/0/changes', dict(day=receipt, criticality=2), 'ops')
            for d, items in enumerate(batch):
                add(f'/deployments/{d}/scans', dict(day=day, packages=items), 'scanner')
        # Independent chronological replay of only the batches then known.
        for day in range(129, 179):
            snapshot = baseline.copy()
            latest = None
            for receipt, when, _, versions in deferred:
                if receipt <= day:
                    latest = versions
                    for pair, v in versions.items():
                        if v < cutoff:
                            snapshot.setdefault(pair, when)
                        else:
                            snapshot.pop(pair, None)
            counts[day] = len(snapshot)*20, sum(start < day-7 for start in snapshot.values())*20
            expected[day] = snapshot, latest
    journal = Journal()
    journal.replace(rows, None)
    doc = journal.export()
    if disk:
        with tempfile.TemporaryDirectory() as tmp:
            with socket.socket() as sock:
                sock.bind(('127.0.0.1', 0))
                test_http.port = sock.getsockname()[1]
            test_http.db = os.path.join(tmp, 'journal.db')
            proc = test_http.start()
            try:
                duration, _ = request(test_http.port, '/_test/import', encode(doc))
                print('disk import %.3fs' % duration, flush=True)
                proc.kill()
                proc.wait()
                before = time.perf_counter()
                proc = test_http.start()
                startup = time.perf_counter()-before
                elapsed, restored = request(test_http.port, '/_test/export')
                assert restored == doc
                peak, summary = request(test_http.port, '/summary')
                count, late = counts[179]
                assert summary == dict(day=179, open_exposures=count, overdue=late,
                                       exploited_open=0, risk=180*(count+4*late))
                print('disk restart %.3fs, export %.3fs, first summary %.3fs' % (startup, elapsed, peak))
                assert startup < 60 and duration < 10 and max(elapsed, peak) < 1
            finally:
                proc.kill()
                proc.wait()
        return
    with serve(journal) as port:
        elapsed, _ = request(port, '/_test/import', encode(doc))
        print('54000 varied scans, key prefix %r, HTTP import %.3fs' % (prefix[:16], elapsed), flush=True)
        duration, restored = request(port, '/_test/export')
        print('export %.3fs' % duration)
        assert restored == doc and duration < 1
        first, summary = request(port, '/summary')
        print('first summary %.3fs' % first, flush=True)
        assert summary['day'] == 179 and summary['open_exposures'] == len(active)*20
        assert summary['overdue'] == sum(day < 172 for day in active.values())*20
        assert elapsed < 10 and first < 1
        if stage == 'v4':
            barrier = threading.Barrier(50)
            def read(day):
                barrier.wait()
                duration, answer = request(port, f'/summary?as_of={day}' + (f'&known={day}' if lag else ''))
                count, late = counts[day]
                assert answer == dict(day=day, open_exposures=count, overdue=late,
                                      exploited_open=0, risk=180*(count+4*late))
                return duration
            with ThreadPoolExecutor(50) as pool:
                peak = max(pool.map(read, range(129, 179)))
            print('50 distinct historical summaries, max %.3fs' % peak)
            assert peak < 1
            if expected:
                def page(day):
                    barrier.wait()
                    elapsed, answer = request(port, f'/exposures?as_of={day}&known={day}&limit=500')
                    assert answer['has_more'] and len(answer['exposures']) == 500
                    for row in answer['exposures']:
                        pair = int(row['deployment_id']), int(row['advisory_id']) % 30
                        snapshot, latest = expected[day]
                        assert row['opened_day'] == snapshot[pair]
                        if latest is not None:
                            assert row['version'] == f'1.0.{latest[pair]}'
                        assert row['via'] == [row['package']]
                    return elapsed
                with ThreadPoolExecutor(50) as pool:
                    peak = max(pool.map(page, range(129, 179)))
                print('50 distinct known exposure pages, max %.3fs' % peak)
                assert peak < 1


def late_regressions():
    varied(lag=1)
    varied(lag=1, revisions=(45, 90), changing=True)
    varied(lag=14, revisions=(45, 90), changing=True)


def amendment_regressions():
    prefix = 'scan/' + chr(34) + chr(92) + chr(233)
    varied(prefix, True, revisions=(90,))
    varied(prefix, True, revisions=(45, 90, 135))
    varied(prefix, True, revisions=(45, 90, 135), changing=True)
    varied(prefix, True, revisions=(45, 90, 135), changing=True, disk=True)


if __name__ == '__main__':
    varied()
