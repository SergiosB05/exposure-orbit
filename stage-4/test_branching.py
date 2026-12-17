"""End-to-end latency regressions for joint search and historical dependency paths."""
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import test_http
from test_http import call, reset
from test_latency import Journal, serve, request


def requirement(p, low=None, high=None):
    return dict(package=str(p), range=dict(introduced=low, fixed=high))


def advisory(p, high=None):
    call('advisories', dict(package=str(p), advisory_id='A', day=0, severity=90,
                            likelihood=0, ranges=[dict(introduced=None, fixed=high)]), 'f', 201)


def chain(end, slots, expected):
    call('_test/reset', reset, status=204)
    inventory = []
    for p in range(18):
        inventory.append(dict(package=str(p), version='0.0.0'))
        for v in range(3):
            edges = []
            if v and (p < 17 or end != 'open'):
                q = 0 if p == 17 and end == 'cycle' else p+1
                edges = [requirement(q, '1.0.0', '3.0.0' if v == 1 else None)]
            call('releases', dict(day=0, package=str(p), version=f'{v}.0.0', requires=edges), 'f', 201)
    advisory(0, '1.0.0')
    call('deployments/d/scans', dict(day=0, packages=inventory), 's')
    start = time.perf_counter()
    plan = call('plans', dict(day=0, slots=slots), status=201)['plan']
    elapsed = time.perf_counter()-start
    print(end, slots, len(plan['upgrades']), '%.4fs' % elapsed, flush=True)
    assert len(plan['upgrades']) == expected
    return elapsed


def history(port):
    deployments = [dict(deployment_id=str(d), team_id='t', criticality=2, windows=[0])
                   for d in range(300)]
    call('_test/reset', dict(reset, deployments=deployments), status=204)
    inventory = []
    for p in range(30):
        inventory.append(dict(package=str(p), version='1.0.0'))
        edges = [requirement(q) for q in range(20, 30)] if p < 20 else []
        call('releases', dict(inventory[-1], day=0, requires=edges), 'f', 201)
    advisory(29)
    for d in range(300):
        call(f'deployments/{d}/scans', dict(day=0, packages=inventory), 's')
    call('plans', dict(day=51, slots=0), status=201)
    call('_test/import', call('_test/export'), status=204)
    barrier = threading.Barrier(50)
    roots = sorted(map(str, range(20)))

    def read(day):
        barrier.wait()
        elapsed, data = request(port, f'/exposures?limit=500&as_of={day}')
        assert len(data['exposures']) == 300 and not data['has_more']
        assert all(x['via'] == roots and x['overdue'] == (day > 7) for x in data['exposures'])
        return elapsed

    with ThreadPoolExecutor(50) as pool:
        peak = max(pool.map(read, range(50)))
    print('50 historical pages max %.4fs' % peak, flush=True)
    return peak


if __name__ == '__main__':
    os.environ['EXPOSURE_DB'] = ':memory:'
    with serve(Journal()) as test_http.port:
        assert max(history(test_http.port), chain('missing', 18, 0), chain('open', 17, 0),
                   chain('cycle', 17, 0), chain('cycle', 18, 18)) < 1
