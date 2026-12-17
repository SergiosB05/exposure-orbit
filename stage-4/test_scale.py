"""Adversarial release history and parallel read regression. Run from stage-1."""
import os
import time
from concurrent.futures import ThreadPoolExecutor
from email.message import Message
from threading import Lock

from server import Journal, encode
from model import Fleet
from test_http import reset
from test_latency import filtered


def run():
    os.environ['EXPOSURE_DB'] = ':memory:'
    j = Journal()
    seed = dict(reset, deployments=[dict(deployment_id=str(i), team_id='t',
                                         criticality=2, windows=[0]) for i in range(300)])
    j.replace([encode(seed)], Fleet(seed))

    def post(path, token, body):
        headers = Message()
        headers['Authorization'] = 'Bearer ' + token
        headers['Idempotency-Key'] = str(len(j.rows))
        status, data = j.request('POST', path, headers, encode(body))
        assert status in (200, 201)
        return data

    for i in range(3000):
        post('/releases', 'f', dict(package='p', version=f'1.0.{i}', day=0))
    for i in range(600):
        ranges = [dict(introduced=None, fixed=f'1.0.{300+i}'),
                  dict(introduced=f'1.0.{899+i}', fixed=None)]
        post('/advisories', 'f', dict(advisory_id=str(i), package='p', day=0,
                                      severity=80, likelihood=20, ranges=ranges))
    for i in range(300):
        post(f'/deployments/{i}/scans', 's', dict(day=0, packages=[
            dict(package='p', version=f'1.0.{i}')]))
    assert j.fleet.totals() == dict(day=0, open_exposures=180000, risk=28800000,
                                    overdue=0, exploited_open=0)
    start = time.perf_counter()
    plan = post('/plans', 'o', dict(day=0, slots=1000))['plan']
    elapsed = time.perf_counter() - start
    print('300 upgrades in %.3fs' % elapsed, flush=True)
    assert len(plan['upgrades']) == 300
    assert all(300 <= int(x['version'].split('.')[-1]) < 1498 for x in plan['upgrades'])
    assert elapsed < 1
    filtered(j)

    lock = Lock()

    def read(i):
        with lock:
            status, data = j.request('GET', '/exposures?limit=500' if i % 2 else '/summary',
                                     {'Authorization': 'Bearer o'}, b'')
        assert status == 200 and encode(data)

    start = time.perf_counter()
    with ThreadPoolExecutor(50) as pool:
        list(pool.map(read, range(50)))
    print('50 mixed reads in %.3fs' % (time.perf_counter() - start))
    doc = j.export()
    start = time.perf_counter()
    j.load(doc)
    print('import in %.3fs' % (time.perf_counter() - start))
    assert j.export() == doc

    # A rare second ecosystem must appear after a cached miss and disappear
    # on replacement. Reuse the same 300 deployments and 600 advisories.
    sparse = Journal()
    sparse.replace([encode(seed)], Fleet(seed))
    j = sparse
    plain = dict(package='p', version='1.0.0')
    wren = dict(plain, ecosystem='wren')
    for item in (plain, wren):
        post('/releases', 'f', dict(item, day=0))
    for i in range(600):
        post('/advisories', 'f', dict(advisory_id=str(i), package='p', day=0,
            ecosystem='plain' if i < 599 else 'wren', severity=90, likelihood=0,
            ranges=[dict(introduced=None, fixed=None)]))
    for i in range(300):
        post(f'/deployments/{i}/scans', 's', dict(day=0, packages=[plain]))
    filtered(j)
    post('/deployments/99/scans', 's', dict(day=1, packages=[plain, wren]))
    filtered(j, [dict(wren, via=['p'], deployment_id='99', advisory_id='599', opened_day=1,
                      accepted_until=None, fix_by=8, overdue=False, exploited=False)])
    post('/deployments/99/scans', 's', dict(day=2, packages=[plain]))
    filtered(j)


if __name__ == '__main__':
    run()
