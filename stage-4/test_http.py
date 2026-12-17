"""Black-box checks against a disposable child service."""
import http.client
import base64
import hashlib
import zlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from itertools import count
from server import Journal, encode

keys = count()
reset = dict(teams=[dict(team_id=t, token=t) for t in 'tu'],
             deployments=[dict(deployment_id=d, team_id=t, criticality=2, windows=[0])
                          for d, t in zip('de', 'tu')],
             feed_token='f', scanner_token='s', ops_token='o')


def call(path, body=None, token='o', status=200, code=None, key=None):
    con = http.client.HTTPConnection('127.0.0.1', port, timeout=10)
    headers = {'Authorization': 'Bearer ' + token}
    if key != '':
        headers['Idempotency-Key'] = key if key is not None else str(next(keys))
    raw = body if isinstance(body, bytes) else json.dumps(body) if body is not None else None
    con.request('GET' if body is None else 'POST', '/' + path, raw, headers)
    res = con.getresponse()
    data = res.read()
    con.close()
    assert res.status == status, (path, status, res.status, data[:200])
    value = json.loads(data) if data else None
    if code:
        assert value['error']['code'] == code and value['error']['message']
    return value


def start():
    proc = subprocess.Popen([sys.executable, '-B', 'server.py'], env=dict(os.environ,
                            EXPOSURE_DB=db, PORT=str(port)))
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline and proc.poll() is None:
        with socket.socket() as sock:
            sock.settimeout(.05)
            if sock.connect_ex(('127.0.0.1', port)) == 0:
                call('health', token='')
                return proc
        time.sleep(.02)
    proc.kill()
    raise AssertionError('startup')


scan = 'deployments/d/scans'
change = 'deployments/d/changes'
read = 'deployments/d'
flag = 'advisories/A/exploited'


def pair(v):
    return dict(package='p', version=v)


def transfer_blocks():
    call('_test/reset', reset, status=204)
    release = dict(pair('1.0.0'), day=5)
    original = call('releases', release, 'f', 201, key='release')
    snapshot = call('_test/export')
    compressed = base64.b64decode(snapshot['events'][0])
    first, second = zlib.decompress(compressed).split(b'\n')
    a, b = zlib.compress(first, 1), zlib.compress(second, 1)

    def block(data):
        return base64.b64encode(data).decode()

    def reject(blocks, expected):
        doc = dict(events=blocks, sha256=hashlib.sha256(encode(blocks)).hexdigest())
        call('_test/import', doc, status=422, code='validation_failed')
        assert call('summary')['day'] == 5
        assert call('releases', release, 'f', 201, key='release') == original
        assert call('_test/export') == expected

    for data in (a + b, a + b'trailing', compressed[:-1], compressed[:2], b'', zlib.compress(b'')):
        reject([block(data)], snapshot)
    reject([block(a), block(b)], snapshot)
    reject([block(compressed) + '\n'], snapshot)
    # Nonzero padding bits can decode to exactly the original compressed bytes.
    alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
    for data in (a, compressed):
        encoded = block(data)
        if encoded.endswith('='):
            pos = len(encoded.rstrip('=')) - 1
            alias = encoded[:pos] + alphabet[alphabet.index(encoded[pos]) + 1] + encoded[pos+1:]
            assert base64.b64decode(alias, validate=True) == data
            reject([alias], snapshot)

    for n in range(127):
        call('releases', dict(pair(f'2.0.{n}'), day=5), 'f', 201)
        if n == 125:
            full = call('_test/export')
            assert len(full['events']) == 1
            call('_test/import', full, status=204)
            assert call('_test/export') == full
    multiple = call('_test/export')
    head, tail = multiple['events']
    reject([head, block(base64.b64decode(tail) + b'trailing')], multiple)
    call('_test/reset', reset, status=204)
    call('_test/import', multiple, status=204)
    assert call('_test/export') == multiple
    call('releases', dict(pair('2.0.126'), day=5), 'f', 409, 'already_released')


def boundaries():
    call('_test/reset', reset, status=204)
    for path, roles in [('tokens', 'o'), ('releases', 'f'), ('advisories', 'f'),
                        (flag, 'f'), (scan, 's'), (change, 'o'), ('plans', 'o')]:
        for token in 'ofst':
            if token not in roles:
                call(path, {}, token, 403, 'forbidden')
        call(path, {}, '', 401, 'unauthenticated')
    for path, roles in [(read, 'ot'), ('exposures', 'ot'), ('advisories/A', 'o'), ('summary', 'o')]:
        for token in 'ofst':
            if token not in roles:
                call(path, token=token, status=403, code='forbidden')
        call(path, token='', status=401, code='unauthenticated')
    for package in ('z', 'a'):
        for v in ('0.0.0', '999999999.0.0'):
            call('releases', dict(package=package, version=v, day=0), 'f', 201)
    packages = [dict(package=p, version='0.0.0') for p in ('z', 'a')]
    result = call(scan, dict(day=0, packages=packages), 's')
    assert result['deployment']['packages'] == [dict(x, ecosystem='plain') for x in packages[::-1]]
    for package in ('z', 'a'):
        a = dict(advisory_id=package, package=package, day=0, severity=0, likelihood=1000,
                 ranges=[dict(introduced='0.0.0', fixed='999999999.0.0')])
        call('advisories', a, 'f', 201, key=package)
        call('advisories', dict(a, severity=101), 'f', 422)
    assert len(call('exposures')['exposures']) == 2
    assert len(call('plans', dict(day=0, slots=1000), status=201)['plan']['upgrades']) == 2
    reject_forged_plan()
    assert call('plans', dict(day=7, slots=0), status=201)['plan']['upgrades'] == []
    call('tokens', dict(day=7, team_id='t', token='new'))
    call(read, token='t', status=401)
    call(read, token='new')
    call('tokens', dict(day=7, team_id='u', token='t'), status=409, code='token_taken')
    call('tokens', dict(day=7, role='ops', token='n'), status=422)
    call('tokens', dict(day=7, team_id='unknown', token='n'), status=404)
    call('releases', dict(day=7, package='z', version='1.0.0'), 'f', 409, 'idempotency_key_reuse', 'z')


def reject_forged_plan():
    doc = call('_test/export')
    blocks = doc['events'].copy()
    rows = zlib.decompress(base64.b64decode(blocks[-1])).splitlines()
    event = json.loads(rows[-1])['v4']
    assert event[2] == '/plans' and event[-1]
    event[-1] = []
    rows[-1] = encode({'v4': event})
    blocks[-1] = Journal.pack(rows)
    forged = dict(events=blocks, sha256=hashlib.sha256(encode(blocks)).hexdigest())
    call('_test/import', forged, status=422, code='validation_failed')
    assert call('_test/export') == doc
    assert call('plans', event[3], status=201, key=event[1])['plan']['upgrades']


def check():
    call('_test/reset', reset, status=204)
    call(scan, b'{', '', 401, 'unauthenticated')
    call('deployments/missing/scans', b'{', 'o', 403, 'forbidden')
    call('deployments/missing/scans', b'{', 's', 404, 'not_found')
    call(read, token='u', status=404)
    assert call(read, token='t')['deployment']['last_scan_day'] is None
    call('summary', token='t', status=403)
    for bad in [dict(reset, ops_token='f'), dict(reset, teams=[]),
                dict(reset, deployments=[dict(reset['deployments'][0], windows=[0, 0])])]:
        call('_test/reset', bad, status=422)
    for v in ['01.0.0', '1.2.3\n', '1234567890.0.0', '0.1', None, True]:
        call('releases', dict(pair(v), day=0), 'f', 422, 'validation_failed')
    for key in ['', 'k' * 201]:
        call('releases', dict(pair('1.0.0'), day=0), 'f', 422, key=key)
    old = dict(day=0, packages=[pair('1.9.0')])
    call(scan, old, 's', 409, 'unknown_release', 'no')
    ranges = [dict(introduced=None, fixed='1.10.0'), dict(introduced='2.0.0', fixed=None)]
    advisory = dict(advisory_id='A', day=0, package='p', ranges=ranges, severity=90, likelihood=0)
    call(flag, dict(day=0), 'f', 404, 'not_found', 'k')
    call('advisories', advisory, 'f', 201, key='a')
    call(flag, dict(day=0), 'f', 404, 'not_found', 'k')
    assert call('advisories/A')['advisory']['exploited_day'] is None
    call('advisories', advisory, 'f', 409, 'already_exists')
    for v in ('1.9.0', '1.10.0', '2.0.0'):
        call('releases', dict(pair(v), day=0), 'f', 201, key=v)
    call('releases', dict(pair('1.9.0'), day=500), 'f', 409, 'already_released')
    call(scan, old, 's', key='scan')
    call(scan, dict(old, packages=old['packages'] * 2), 's', 422)
    call(scan, dict(old, packages=[dict(pair('1.9.0'), x=1)]), 's', 422)
    for i, severity in zip('BCD', [89, 40, 0]):
        call('advisories', dict(advisory, advisory_id=i, severity=severity), 'f', 201)
    call(scan, dict(day=1, packages=[pair('2.0.0')]), 's')
    rows = call('exposures')['exposures']
    assert [x['fix_by'] for x in rows] == [7, 30, 90, 180]
    assert call('exposures?after=d%2FA&limit=1', token='t') == dict(exposures=rows[1:2], has_more=True)
    assert not call('exposures', token='u')['exposures']
    call('exposures?deployment_id=d', token='u', status=404)
    for q in ['limit=0', 'limit=501', 'after=d/', 'after=d/a/b']:
        call('exposures?' + q, status=422)
    call(flag, dict(day=7), 'f', key='flag')
    assert call('advisories', advisory, 'f', 201, key='a')['advisory']['exploited_day'] is None
    call(flag, dict(day=7), 'f', 409, 'already_exploited')
    assert call('advisories/A')['advisory']['exploited_day'] == 7
    assert call('summary')['risk'] == 2 * (900 + 89 + 40)
    call(change, dict(day=8, criticality=5), key='change')
    assert call('summary') == dict(day=8, risk=5*(4500+89+40), overdue=1,
                                   exploited_open=1, open_exposures=4)
    call(scan, dict(day=8, packages=[]), 's')
    assert not call('exposures')['exposures']
    call(scan, dict(old, day=8), 's')
    assert call('exposures')['exposures'][0]['fix_by'] == 15
    for slots in [-1, 1001, False]:
        call('plans', dict(day=8, slots=slots), status=422)
    assert not call('plans', dict(day=8, slots=1), status=201)['plan']['upgrades']
    call(change, dict(day=9, windows=[2]))
    plan = dict(day=9, slots=1000)
    assert call('plans', plan, status=201, key='p')['plan']['upgrades'] == [
        dict(pair('1.10.0'), ecosystem='plain', deployment_id='d')]
    call('plans', plan, status=409, code='already_planned')
    assert call(read)['deployment']['packages'] == [dict(x, ecosystem='plain') for x in old['packages']]
    call('tokens', dict(day=10, token='x', role='feed', team_id='t'), status=422)
    rotation = dict(day=10, role='feed', token='x')
    assert call('tokens', rotation, key='r') == {'token': dict(day=10, role='feed')}
    call(flag, dict(day=7), 'f', 401)
    call('tokens', dict(rotation, token='f'), status=409, code='token_taken')
    call('releases', dict(pair('1.9.0'), day=0), 'x', 201, key='1.9.0')
    call(flag, dict(day=7), 'x', 409, 'idempotency_key_reuse', 'a')
    call(change, dict(day=0, criticality=1), status=409, code='stale_time')
    call(change, dict(day=0, criticality=True), status=422, key='change')
    with ThreadPoolExecutor(50) as pool:
        t = time.monotonic()
        results = list(pool.map(lambda i: call('releases', dict(pair('3.0.0'), day=11),
                                               'x', 201, key='k'*200), range(50)))
        assert all(r == results[0] for r in results)
        list(pool.map(lambda i: call('releases', dict(pair('4.0.'+str(i)), day=11),
                                     'x', 201), range(50)))
        print('50 retries and 50 distinct writes in %.3fs' % (time.monotonic()-t))
    return call('_test/export')


def replay(doc):
    old = dict(day=0, packages=[pair('1.9.0')])
    assert call('_test/export') == doc
    call(flag, dict(day=0), 'x', 404, 'not_found', 'k')
    call(flag, dict(day=1), 'x', 409, 'idempotency_key_reuse', 'k')
    call(scan, old, 's', 409, 'unknown_release', 'no')
    assert call(scan, old, 's', key='scan')['deployment']['last_scan_day'] == 0
    assert call(flag, dict(day=7), 'x', key='flag')['advisory']['exploited_day'] == 7
    assert call(change, dict(day=8, criticality=5), key='change')['deployment']['windows'] == [0]
    assert call('plans', dict(day=9, slots=1000), status=201, key='p')['plan']['upgrades']
    call('tokens', dict(day=10, role='feed', token='x'), key='r')
    assert call('summary')['day'] == 11
    call('_test/import', dict(doc, sha256='bad'), status=422)
    assert call('_test/export') == doc


def scanner_keys():
    call('_test/reset', reset, status=204)
    keys = ['/', 'scan/1', r'scan\u002f1', 'a "quote" \\ / ? ! ` :', 'é'*200, '\\'*200, '"'*200]
    saved = []
    for day, key in enumerate(keys):
        body = dict(packages=[], day=day)
        reply = call(scan, body, 's', key=key)
        saved.append((key, body, reply))
    call(scan, dict(day=7, packages=[pair('1.0.0')]), 's', 409, 'unknown_release', 'no/"\\')
    call('releases', dict(pair('1.0.0'), day=8), 'f', 201)
    doc = call('_test/export')
    rows = zlib.decompress(base64.b64decode(doc['events'][0])).splitlines()
    original = json.loads(rows[1])
    for bad in ['', '"'*201, 'scan/1', None, 1]:
        original['v4'][1] = bad
        blocks = [Journal.pack([rows[0], encode(original), *rows[2:]])]
        forged = dict(events=blocks, sha256=hashlib.sha256(encode(blocks)).hexdigest())
        call('_test/import', forged, status=422, code='validation_failed')
        assert call('_test/export') == doc
    call('_test/reset', reset, status=204)
    call('_test/import', doc, status=204)
    return saved


def verify_scanner_keys(saved):
    for key, body, reply in saved:
        assert call(scan, body, 's', key=key) == reply
        call(scan, dict(body, day=9), 's', 409, 'idempotency_key_reuse', key)
    call(scan, dict(day=7, packages=[pair('1.0.0')]), 's', 409, 'unknown_release', 'no/"\\')
    assert call('summary')['day'] == 8


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        port = sock.getsockname()[1]
        sock.close()
        db = os.path.join(tmp, 'data')
        child = start()
        try:
            transfer_blocks()
            boundaries()
            snapshot = check()
            child.kill()
            child.wait()
            child = start()
            replay(snapshot)
            call('_test/reset', reset, status=204)
            assert call('summary')['day'] == 0
            call('_test/import', snapshot, status=204)
            replay(snapshot)
            saved = scanner_keys()
            verify_scanner_keys(saved)
            child.kill()
            child.wait()
            child = start()
            verify_scanner_keys(saved)
            print('HTTP, abrupt restart and transfer checks passed')
        finally:
            child.kill()
            child.wait()
