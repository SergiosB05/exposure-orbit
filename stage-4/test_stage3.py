"""Run against disposable Stage 2 and Stage 3 HTTP processes."""
import os
import socket
import tempfile
import test_http as h
from test_http import call, reset, scan

ONE, MID, TWO = '1.0.0', '1.1.0', '2.0.0'


def req(name, lo=None, hi=None):
    return dict(package=name, range=dict(introduced=lo, fixed=hi))


def item(name, version=ONE):
    return dict(package=name, version=version)


def release(name, v=ONE, deps=None):
    body = dict(item(name, v), day=0)
    if deps is not None:
        body['requires'] = deps
    out = call('releases', body, 'f', 201)['release']
    assert out == dict(body, ecosystem='plain', requires=deps or [])


def advisory(name, day=0, severity=90):
    call('advisories', dict(advisory_id=name, package=name, severity=severity, likelihood=10,
                            ranges=[req(name, None, MID)['range']], day=day), 'f', 201)


def plan(day, slots):
    return {x['package']: x['version'] for x in
            call('plans', dict(day=day, slots=slots), status=201)['plan']['upgrades']}


def graph():
    call('_test/reset', reset, status=204)
    for bad in (None, {}, [req('app')], [req('x')]*2, [req('x', ONE, ONE)],
                [req('x', 'bad')], [dict(req('x'), ecosystem='plain')],
                [dict(package='x', range={'fixed': None})], [req(str(i)) for i in range(11)]):
        call('releases', dict(item('app'), day=0, requires=bad), 'f', 422)
    release('app', deps=[req(str(i)) for i in range(10)])
    release('api', deps=[req('libz', None, MID)])
    release('worker', deps=[req('libz', None, MID)])
    release('api', TWO, [req('libz', MID)])
    release('worker', TWO, [req('libz', MID, TWO)])
    for v in (ONE, MID, TWO):
        release('libz', v)
    release('broken', deps=[req('absent')])
    advisory('libz', severity=0)
    packages = [item(x) for x in ('api', 'worker', 'libz', 'broken')]
    call(scan, dict(day=0, packages=packages), 's')
    assert plan(0, 2) == {}
    assert plan(7, 3) == {'api': TWO, 'worker': TWO, 'libz': MID}
    assert call('exposures')['exposures'][0]['via'] == ['api', 'worker']
    call('_test/reset', reset, status=204)
    release('entry', deps=[req('a'), req('b'), req('missing')])
    release('a', deps=[req('c', TWO)])
    release('b', deps=[req('c')])
    release('c', deps=[req('a')])
    release('c', TWO, [req('a', TWO)])
    release('a', TWO, [req('c', TWO)])
    advisory('c')
    call(scan, dict(day=1, packages=[item(x) for x in ('a', 'c')]), 's')
    call(scan, dict(day=3, packages=[item(x) for x in ('entry', 'b', 'c', 'a')]), 's')
    call(h.change, dict(day=3, criticality=4), 'o')
    call('advisories/c/exploited', dict(day=5), 'f')
    assert plan(7, 2) == {'a': TWO, 'c': TWO}
    call(scan, dict(day=9, packages=[]), 's')
    call(scan, dict(day=10, packages=[item('c')]), 's')
    call(scan, dict(day=10, packages=[item('c'), item('b')]), 's')
    for endpoint in ('summary', 'exposures', h.read):
        for day in ('', '11', '-1', '1.5', 'x', '2&as_of=3'):
            call(endpoint+'?as_of='+day, status=422)
    call('exposures?deployment_id=e&as_of=11', token='t', status=404)
    check_history()


def check_history():
    assert call(h.read+'?as_of=0')['deployment']['last_scan_day'] is None
    assert call(h.read+'?as_of=2')['deployment']['criticality'] == 2
    assert call(h.read+'?as_of=3')['deployment']['criticality'] == 4
    for day, expected in [(0, 0), (1, 180), (2, 180), (3, 360), (4, 360),
                          (5, 3600), (8, 3600), (9, 0), (10, 3600)]:
        assert call('summary?as_of='+str(day))['risk'] == expected
        rows = call('exposures?limit=1&ecosystem=plain&as_of='+str(day), token='t')['exposures']
        assert len(rows) == bool(expected)
        if rows:
            assert rows[0]['via'] == ([] if day < 3 else ['b'] if day == 10 else ['entry'])
            assert rows[0]['opened_day'] == (10 if day == 10 else 1)
            assert rows[0]['exploited'] == (day >= 5)


def shared():
    call('_test/reset', reset, status=204)
    for package, other in [('a', 'b'), ('b', 'a')]:
        for n in (1, 2):
            body = dict(package=package, version=str(n), ecosystem='heron', day=0,
                        requires=[req(other, str(n), str(n+1))])
            assert call('releases', body, 'f', 201)['release'] == body
    call('releases', dict(day=0, package='root', ecosystem='heron', version='1',
                          requires=[req('a')]), 'f', 201)
    release('root', deps=[req('a')])
    for d in 'de':
        items = [dict(package=p, version='0!1.0', ecosystem='heron') for p in 'ab']
        call('deployments/'+d+'/scans', dict(day=0, packages=items+[item('root')]), 's')
    call('advisories', dict(day=1, advisory_id='B', ecosystem='heron', package='b',
                           ranges=[req('b', None, '2')['range']], severity=90, likelihood=0), 'f', 201)
    call(scan, dict(day=2, packages=[dict(package=p, ecosystem='heron', version='1.0.0')
                                     for p in ('a', 'b', 'root')]), 's')
    call('advisories/B/exploited', dict(day=9), 'f')
    assert call('summary?as_of=0')['open_exposures'] == 0
    assert call('summary?as_of=8')['risk'] == 360
    assert call('summary')['risk'] == 18000
    assert call('exposures?as_of=1')['exposures'][0]['via'] == []
    row = call('exposures?as_of=2&ecosystem=heron&limit=1')['exposures'][0]
    assert (row['opened_day'], row['version'], row['via']) == (1, '1.0.0', ['root'])
    assert not plan(14, 1)
    upgrades = call('plans', dict(day=21, slots=2), status=201)['plan']['upgrades']
    assert {(x['deployment_id'], x['package'], x['version']) for x in upgrades} == {
        (d, p, '2') for d in 'de' for p in 'ab'}
    call('yanks', dict(package='a', version='2.0', ecosystem='heron', day=22), 'f')
    assert not plan(28, 2)
    doc = call('_test/export')
    call('_test/import', doc, status=204)
    assert call('exposures?as_of=2&ecosystem=heron&limit=1')['exposures'][0] == row


def migrated():
    for path in ('summary', h.read, 'exposures'):
        call(path+'?as_of=3', status=422)
        call(path+'?as_of=4')
    assert call('releases', old_release, 'f', 201, key='old') == old_response
    assert call('summary?as_of=4')['day'] == 4


old_release = dict(day=4, package='lib', ecosystem='heron', version='1')
with tempfile.TemporaryDirectory() as tmp:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        h.port = sock.getsockname()[1]
    h.db = os.path.join(tmp, 'old')
    here = os.getcwd()
    os.chdir('../stage-2')
    child = h.start()
    try:
        call('_test/reset', reset, status=204)
        old_response = call('releases', old_release, 'f', 201, key='old')
        old_doc = call('_test/export')
    finally:
        child.kill()
        child.wait()
        os.chdir(here)
    h.db = os.path.join(tmp, 'new')
    child = h.start()
    try:
        call('_test/import', old_doc, status=204)
        migrated()
        call('releases', dict(old_release, version='2', day=6), 'f', 201)
        call('_test/import', call('_test/export'), status=204)
        child.kill()
        child.wait()
        child = h.start()
        migrated()
        shared()
        graph()
        doc = call('_test/export')
        call('_test/reset', reset, status=204)
        call('_test/import', doc, status=204)
        check_history()
        child.kill()
        child.wait()
        child = h.start()
        check_history()
        print('Requirements, via, joint plans, as_of, Stage 2 migration and restart passed')
    finally:
        child.kill()
        child.wait()
