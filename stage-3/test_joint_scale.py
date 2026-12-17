"""A 30-package cycle needing all 30 upgrades together."""
import time
from test_http import reset
from model import Fleet

f = Fleet(dict(reset, deployments=[dict(deployment_id=str(d), team_id='t', criticality=3,
                                       windows=[0]) for d in range(300)]))
for p in range(30):
    for v in range(100):
        f.apply('releases', None, dict(package=str(p), version=f'{v}.0.0', day=0,
                requires=[dict(package=str((p+1)%30), range=dict(introduced='1.0.0', fixed=None))]), None)
    for i in range(20):
        f.apply('advisories', None, dict(advisory_id=f'{p}-{i}', severity=90, likelihood=0,
                day=0, package=str(p), ranges=[dict(introduced=None, fixed='1.0.0')]), None)
for d in f.deployments:
    f.apply('scans', d, dict(packages=[dict(package=str(p), version='0.0.0')
                                      for p in range(30)], day=0), None)
for slots, expected in [(1000, 990), (29, 0), (30, 30)]:
    start = time.monotonic()
    assert len(f.plan(0, slots)) == expected
    elapsed = time.monotonic()-start
    print(slots, 'slots,', expected, 'upgrades in %.3fs' % elapsed)
    assert elapsed < 1
