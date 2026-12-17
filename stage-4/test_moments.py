"""Compare historical responses with direct sorted-event replay."""
from random import Random
from test_http import reset
from model import Fleet


def check(seed):
    rng = Random(seed)
    f = Fleet(reset)
    events = []
    for v in range(1, 4):
        f.apply('releases', None, dict(day=0, package='p', version=f'{v}.0.0'), None)

    def send(op, day, value, body):
        f.apply(op, 'd' if op == 'scans' else 'A', dict(day=day, **body), None)
        f.day = max(f.day, day)
        events.append((day, len(events), f.day, op, value))

    def ranges(n):
        return [dict(introduced=None, fixed=f'{n}.0.0')]

    send('advisories', 0, (3, 90), dict(advisory_id='A', package='p', severity=90,
                                       likelihood=7, ranges=ranges(3)))
    for day in range(25):
        if day == 18:
            send('exploited', day, 3, dict(since=3))
        for _ in range(3):
            if rng.randrange(3):
                v = rng.randrange(4)
                when = rng.randint(max(0, f.day-14), day)
                send('scans', when, v, dict(packages=[dict(package='p', version=f'{v}.0.0')] if v else []))
            else:
                hi, severity = rng.randrange(1, 5), rng.choice([70, 90, 0])
                send('amendments', day, (hi, severity), dict(ranges=ranges(hi), severity=severity))
    send('withdrawal', 25, None, {})
    for day in range(26):
        for known in range(day, 26):
            installed = hi = 0
            start = None
            for when, _, receipt, op, value in sorted(events):
                if when > day or receipt > known:
                    continue
                if op == 'scans':
                    installed = value
                elif op in ('advisories', 'amendments'):
                    hi, severity = value
                elif op == 'withdrawal':
                    hi = 0
                if not 0 < installed < hi:
                    start = None
                elif start is None:
                    start = when
            past = f.at(day, known)
            rows = past.exposures(None, None, ('',''), 100, None)['exposures']
            assert len(rows) == int(start is not None), (seed, day, known, rows)
            risk = 0
            if rows:
                x = rows[0]
                due = start + {90:7, 70:30, 0:180}[severity]
                flagged = known >= 18 and day >= 3
                assert (x['opened_day'], x['fix_by'], x['version'], x['exploited']) == (
                    start, due, f'{installed}.0.0', flagged), (seed, day, known, x)
                risk = 2*severity*(10 if flagged else 1)*(5 if day > due else 1)
            assert past.totals()['risk'] == risk


def new_release_backfill():
    f = Fleet(reset)
    item = dict(package='p', version='1.0.0')
    covered = [dict(introduced=None, fixed='2.0.0')]
    f.apply('advisories', None, dict(day=0, package='p', advisory_id='A',
                                     severity=90, likelihood=0, ranges=covered), None)
    f.apply('amendments', 'A', dict(day=9, ranges=[dict(introduced=None, fixed='1.0.0')]), None)
    f.apply('amendments', 'A', dict(day=9, ranges=covered), None)
    f.day = 10
    assert f.at(9).totals()['risk'] == 0
    f.apply('releases', None, dict(day=10, **item), None)
    f.apply('scans', 'd', dict(day=0, packages=[item]), None)
    assert f.at(8, 9).totals()['risk'] == 0
    assert f.at(8).totals()['risk'] == 900
    assert f.at(9).totals()['risk'] == 180
    assert f.at(9).exposures(None, None, ('', ''), 1, None)['exposures'][0]['opened_day'] == 9


new_release_backfill()
for seed in range(20):
    check(seed)
print('7020 (as_of, known) pairs matched ordered-event replay')
