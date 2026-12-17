"""Two deterministic 90-day examples with one slot daily and all windows open.

One plain package with two advisories, each covering version 1. The first
advisory is more severe and fixed by version 2. Version 3 fixes both.
The starting policy takes version 2 and then version 3 on the following day.
"""
from model import Fleet
from test_http import reset


def quarter(starting, severity):
    f = Fleet(dict(reset, deployments=[dict(reset['deployments'][0], windows=list(range(7)))]))
    for n in (1, 2, 3):
        f.apply('releases', None, dict(package='p', version=f'{n}.0.0', day=0), None)
    for n, score in [(2, 95), (3, severity)]:
        f.apply('advisories', None, dict(package='p', advisory_id=str(n), severity=score,
                likelihood=0, ranges=[dict(introduced=None, fixed=f'{n}.0.0')], day=0), None)
    f.apply('scans', 'd', dict(day=0, packages=[dict(package='p', version='1.0.0')]), None)
    loss = 0
    for day in range(90):
        f.day = day
        if starting:
            # At most one upgrade is possible per day in this fleet.
            active = f.coverage['plain', 'p'][f.running['d']['plain', 'p']]
            targets = [f'{max(active, key=lambda i:f.advisories[i]["severity"])}.0.0'] if active else []
        else:
            targets = [x['version'] for x in f.plan(day, 1)]
        if targets:
            f.apply('scans', 'd', dict(day=day, packages=[dict(package='p', version=targets[0])]), None)
        f.summary = None
        loss += f.totals()['risk']
    return loss


for severity in (40, 89):
    result = quarter(True, severity), quarter(False, severity)
    assert result == (2*severity, 0)
    print('90-day starting and selected loss', result)
