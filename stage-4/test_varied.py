"""Loopback regressions with distinct installations across deployments and days."""
import os
import random
from types import SimpleNamespace
from dependencies import sources
from history import History
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import test_http
from server import Journal, encode, restore
from test_branching import requirement
from test_latency import request, serve


def fixture(count, planning, distinct=False, eco='plain', majors=100):
    deployments = [dict(deployment_id=str(d), team_id='t', criticality=2, windows=[0])
                   for d in range(count)]
    rows = [encode(dict(test_http.reset, deployments=deployments))]

    def add(path, body, role='feed'):
        rows.append(encode({'v4': [[role, None], str(len(rows)), path, body]}))

    for p in range(30):
        for v in range(majors) if planning else ([1, 2] if p < 20 else [1]):
            if planning:
                edges = [requirement((p+1)%30, '50.0.0', f'{51+v%50 if distinct else 100+v}.0.0')]
            else:
                edges = [requirement(q) for q in range(19+v, 30)] if p < 20 else []
            add('/releases', dict(day=0, ecosystem=eco, package=str(p), version=f'{v}.0.0', requires=edges))
        for i in range(20 if planning else int(p == 29)):
            add('/advisories', dict(day=0, ecosystem=eco, package=str(p), advisory_id=f'{p}-{i}',
                severity=90, likelihood=0, ranges=[dict(introduced=None, fixed='50.0.0' if planning else None)]))
    for day in range(1 if planning else 50):
        for d in range(count):
            packages = []
            for p in range(30):
                v = (d // 50**p) % 50 if planning else 1 + (((count*day+d) >> p) & 1)
                packages.append(dict(ecosystem=eco, package=str(p), version=f'{v}.0.0'))
            add(f'/deployments/{d}/scans', dict(day=day, packages=packages), 'scanner')
    journal = Journal()
    journal.replace(rows, restore(rows))
    return journal


def plan(count, slots=29, distinct=False, eco='plain', majors=100):
    with serve(fixture(count, True, distinct, eco, majors)) as test_http.port:
        start = time.perf_counter()
        upgrades = test_http.call('plans', dict(day=0, slots=slots), status=201)['plan']['upgrades']
        duration = time.perf_counter()-start
        assert len(upgrades) == (min(count, slots//30)*30 if eco == 'plain' else count*30*int(slots >= 30))
        assert all(int(x['version'].split('.')[0]) >= 50 for x in upgrades)
        print(eco, 'distinct' if distinct else 'equivalent', count, 'deployments', slots, 'slots', len(upgrades), 'upgrades %.4fs' % duration, flush=True)
        return duration


def pages():
    with serve(fixture(300, False)) as test_http.port:
        test_http.call('plans', dict(day=51, slots=0), status=201)
        barrier = Barrier(50)
        roots = sorted(map(str, range(20)))

        def read(day):
            barrier.wait()
            elapsed, data = request(test_http.port, f'/exposures?limit=500&as_of={day}')
            assert len(data['exposures']) == 300 and not data['has_more']
            assert all(x['via'] == roots and x['overdue'] == (day > 7)
                       and x['opened_day'] == 0 for x in data['exposures'])
            return elapsed

        with ThreadPoolExecutor(50) as pool:
            peak = max(pool.map(read, range(50)))
        print('50 varied historical pages max %.4fs' % peak, flush=True)
        return peak


def compare_paths():
    rng = random.Random(44)
    packages = [(eco, str(p)) for eco in ('plain', 'wren') for p in range(15)]
    fleet = SimpleNamespace(revisions={}, advisories={}, coverage={}, ordered={}, dependencies={})
    index = History(fleet)
    for v in range(5):
        for p in packages:
            fleet.ordered.setdefault(p, []).append(v)
            fleet.dependencies[p, v] = {q: (None, None) for q in packages
                                        if p != q and p[0] == q[0] and rng.random() < .15}
        index.compile_edges()
        for _ in range(200):
            running = {p: rng.randrange(v+1) for p in packages if rng.random() < .8}
            installed = required = 0
            for p, version in running.items():
                bit, edges = index.edges[p][version]
                installed |= bit
                required |= edges
            expected = sources(running, fleet.dependencies)
            assert all(index.sources(p, installed, installed & ~required) == expected[p]
                       for p in running)
    print('1000 mixed inventories matched forward graph traversal')


if __name__ == '__main__':
    os.environ['EXPOSURE_DB'] = ':memory:'
    compare_paths()
    assert plan(1, 29, True, "wren", 72) < 1
    for eco in ("wren", "heron", "crane"):
        for count, slots in [(1, 29), (15, 29), (300, 29), (300, 30)]:
            assert plan(count, slots, True, eco) < 1
    assert max(plan(15), pages(), plan(300), plan(300, 30), plan(300, 1000),
               plan(300, distinct=True), plan(300, 30, True), plan(300, 1000, True)) < 1
