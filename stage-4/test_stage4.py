"""Disk-backed HTTP checks for moment order, cutoffs, retries and migration."""
import os
import socket
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier

import test_http as h
from test_http import call, reset, scan, read, pair, flag, change

amend = 'advisories/A/amendments'
withdraw = 'advisories/A/withdrawal'
published = dict(day=1, advisory_id='A', package='p', severity=90, likelihood=5,
                 ranges=[dict(introduced=None, fixed='2.0.0')])
accept = dict(day=18, deployment_id='d', advisory_id='A', until=20)
items = [pair('1.0.0')]


def start(label):
    before = time.perf_counter()
    child = h.start()
    elapsed = time.perf_counter()-before
    print(label, 'health %.3fs' % elapsed)
    assert elapsed < 60
    return child


def seed():
    call('_test/reset', reset, status=204)
    for v in ['1.0.0', '2.0.0']:
        call('releases', dict(day=0, **pair(v)), 'f', 201)
    result = call('advisories', published, 'f', 201, key='publish')
    call(scan, dict(day=2, packages=items), 's', key='initial')
    return result


def row(day, known=None):
    query = '?as_of='+str(day)+('' if known is None else '&known='+str(known))
    page = call('exposures'+query+'&limit=1&ecosystem=plain', token='t')
    summary = call('summary'+query)
    assert len(page['exposures']) == summary['open_exposures']
    return page['exposures'][0] if page['exposures'] else None


def verify():
    assert row(10, 10)['opened_day'] == 2 and row(10, 10)['overdue']
    assert row(10, 17)['exploited'] is False
    assert row(10, 18) is None and row(11, 18)['exploited'] and row(10) is None
    assert row(11)['opened_day'] == 11
    assert row(12)['fix_by'] == 42 and row(12)['opened_day'] == 12
    assert row(18)['accepted_until'] == 23
    assert row(21)['opened_day'] == 21 and row(21)['accepted_until'] == 23
    assert row(24)['accepted_until'] is None
    assert row(29)['overdue'] and call('summary?as_of=29')['risk'] == 9000
    assert row(30) is None
    assert call('acceptances', accept, 't', 201, key='acc')['acceptance']['until'] == 20
    assert call(amend, dict(day=12, severity=80), 'f', key='sev')['advisory']['severity'] == 80
    assert call(withdraw, dict(day=30), 'f', key='wd')['advisory']['withdrawn_day'] == 30
    call('acceptances', dict(accept, advisory_id='B'), 'o', 409, 'not_exposed', 'no')
    call(scan, dict(day=3, packages=[]), 's', 409, 'stale_time', 'stale')
    assert call(scan, dict(day=4, packages=[]), 's', key='late')['deployment']['last_scan_day'] == 11


def new_keys():
    start_time = time.perf_counter()
    call('_test/reset', reset, status=204)
    elapsed = time.perf_counter()-start_time
    print('reset latency %.3fs' % elapsed)
    assert elapsed < 10
    call(amend, dict(day=2, severity=80), 'f', 404, 'not_found', 'missing')
    call('advisories', published, 'f', 201)
    call(amend, dict(day=2, severity=80), 'f', 404, 'not_found', 'missing')
    for path, body, token in [(amend, dict(day=2, severity=80), 'f'),
                              (withdraw, dict(day=2), 'f'), (flag, dict(day=2, since=1), 'f'),
                              ('acceptances', accept, 't')]:
        for key in ('', 'a'*201):
            call(path, body, token, 422, 'validation_failed', key)
    body = dict(day=2, severity=0)
    response = call(amend, body, 'f', key='k'*200)
    call('tokens', dict(day=3, role='feed', token='fresh'))
    assert call(amend, body, 'fresh', key='k'*200) == response
    call(withdraw, dict(day=2), 'fresh', 409, 'idempotency_key_reuse', 'k'*200)
    call('acceptances', accept, 't', 409, 'not_exposed', 'a')
    call('tokens', dict(day=4, team_id='t', token='team'))
    call('acceptances', accept, 'team', 409, 'not_exposed', 'a')
    assert call('summary')['day'] == 4


def exercise():
    a = seed()['advisory']
    assert a['withdrawn_day'] is a['amended_day'] is None
    for query in ('known=2', 'as_of=2&known=1', 'as_of=1&known=3', 'as_of=0&known=-1',
                  'as_of=0&known=2&known=2', 'as_of=0&known='):
        for endpoint in ('summary', 'exposures'):
            call(endpoint+'?'+query, status=422)
    for body in [dict(day=2), dict(day=2, severity=False), dict(day=2, ranges=[]),
                 dict(day=2, ranges=[dict(introduced='1', fixed=None)])]:
        call(amend, body, 'f', 422)
    call(amend, {}, 't', 403)
    call('advisories/B/amendments', {}, 'f', 404)
    call(withdraw, dict(day=2, extra=0), 'f', 422)
    for since in [True, -1, 3, 1.0]:
        call(flag, dict(day=2, since=since), 'f', 422)
    call(flag, dict(day=2, since=0), 'f', 409, 'before_publication')
    call(scan, dict(day=11, packages=items), 's')
    call(amend, dict(day=12, ranges=[dict(introduced='2.0.0', fixed=None)]), 'f')
    call(amend, dict(day=12, ranges=published['ranges']), 'f')
    call(amend, dict(day=12, severity=80), 'f', key='sev')
    call(flag, dict(day=18, since=8), 'f')
    call(flag, dict(day=18), 'f', 409, 'already_exploited')
    assert call('summary?as_of=10')['risk'] == 9000
    assert call('summary?as_of=10&known=17')['risk'] == 900
    call(scan, dict(day=3, packages=[]), 's', 409, 'stale_time', 'stale')
    call(scan, dict(day=4, packages=[]), 's', key='late')
    assert call(read)['deployment']['last_scan_day'] == 11
    assert call(read+'?as_of=10')['deployment']['packages'] == []
    call(change, dict(day=17, criticality=4), 'o', 409, 'stale_time')
    call('acceptances', accept, 'u', 404)
    call('acceptances', accept, 'f', 403)
    call('acceptances', dict(accept, until=17), 't', 422)
    call('acceptances', dict(accept, advisory_id='B'), 'o', 409, 'not_exposed', 'no')
    barrier = Barrier(50)
    def retry(_):
        barrier.wait()
        before = time.perf_counter()
        assert call('acceptances', accept, 't', 201, key='acc')['acceptance']['from'] == 18
        return time.perf_counter()-before
    with ThreadPoolExecutor(50) as pool:
        peak = max(pool.map(retry, range(50)))
        print('50 acceptance retries peak %.3fs' % peak)
        assert peak < 1
    call('acceptances', dict(accept, until=23), 't', 409, 'idempotency_key_reuse', 'acc')
    call('acceptances', dict(accept, until=23), 'o', 201)
    assert call('summary') == dict(day=18, risk=0, open_exposures=1, exploited_open=1, overdue=0)
    call(scan, dict(day=21, packages=[]), 's')
    call(scan, dict(day=21, packages=items), 's')
    assert not call('plans', dict(day=21, slots=1), status=201)['plan']['upgrades']
    call(amend, dict(day=24, severity=90), 'f')
    assert len(call('plans', dict(day=28, slots=1), status=201)['plan']['upgrades']) == 1
    assert call(read)['deployment']['packages'][0]['version'] == '1.0.0'
    call(withdraw, dict(day=30), 'f', key='wd')
    for path in (withdraw, flag, amend):
        call(path, dict(day=30, severity=0) if path == amend else dict(day=30), 'f', 409, 'withdrawn')


def migrated():
    assert call('advisories', published, 'f', 201, key='publish') == original
    assert 'amended_day' not in original['advisory']
    assert call('advisories/A')['advisory']['withdrawn_day'] is None
    call(scan, dict(day=8, packages=[]), 's', 409, 'stale_time')
    call('summary?as_of=2&known=8', status=422)
    assert row(2, 9)['opened_day'] == 2
    assert row(2)['opened_day'] == 2


with tempfile.TemporaryDirectory() as tmp:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        h.port = sock.getsockname()[1]
    h.db = os.path.join(tmp, 'old')
    here = os.getcwd()
    os.chdir('../stage-3')
    proc = h.start()
    try:
        original = seed()
        call(change, dict(day=9, windows=[0]))
        doc = call('_test/export')
    finally:
        proc.kill()
        proc.wait()
        os.chdir(here)
    h.db = os.path.join(tmp, 'new')
    proc = start('cold')
    try:
        call('_test/import', doc, status=204)
        migrated()
        call(scan, dict(day=9, packages=items), 's')
        call(change, dict(day=15, criticality=3))
        call('_test/import', call('_test/export'), status=204)
        proc.kill()
        proc.wait()
        proc = start('mixed abrupt restart')
        migrated()
        new_keys()
        exercise()
        verify()
        doc = call('_test/export')
        call('_test/import', doc, status=204)
        verify()
        proc.kill()
        proc.wait()
        proc = start('native abrupt restart')
        verify()
        print('Stage 4 moments, knowledge, acceptance, migration and retries passed')
    finally:
        proc.kill()
        proc.wait()
