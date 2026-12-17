"""Independent enumeration of all allowed extensions on small graphs."""
import itertools
import random
from model import Fleet
from test_http import reset

rng = random.Random(37)
names = 'abcd'


def check(eco):
    fleet = Fleet(dict(reset, deployments=reset['deployments'][:1]))
    edges = {}
    bad = {}
    yanked = set()
    for p in names:
        bad[p] = rng.randrange(1, 4)
        fleet.apply('advisories', None, dict(day=0, ecosystem=eco, package=p, advisory_id=p,
                    severity=rng.choice([0, 50, 90]), likelihood=0,
                    ranges=[dict(introduced=None, fixed=f'{bad[p]+1}.0.0')]), None)
        for v in (1, 2, 3):
            edges[p, v] = {q:rng.randrange(1, 4) for q in names+'x' if q!=p and rng.random()<.25}
            reqs = [dict(package=q, range=dict(introduced=f'{n}.0.0', fixed=f'{n+1}.0.0'))
                    for q, n in edges[p,v].items()]
            body = dict(day=0, ecosystem=eco, package=p, version=f'{v}.0.0')
            fleet.apply('releases', None, dict(body, requires=reqs), None)
            if rng.random() < .15:
                fleet.apply('yanks', None, body, None)
                yanked.add((p,v))
    fleet.apply('scans', 'd', dict(day=0, packages=[
        dict(ecosystem=eco, package=p, version='1.0.0') for p in names]), None)

    def valid(final):
        return all((p,v) not in yanked or v==1 for p,v in final.items()) and all(
            final.get(q)==n or (v==1 and final.get(q,1)==1)
            for p,v in final.items() for q,n in edges[p,v].items())

    possible = [dict(zip(names,t)) for t in itertools.product((1,2,3), repeat=4)]
    for slots in range(5):
        result = fleet.plan(0, slots)
        selected = {x['package']:int(x['version'][0]) for x in result}
        assert len(selected)==len(result)<=slots
        assert valid({p:selected.get(p,1) for p in names})
        for final in possible:
            if sum(v>1 for v in final.values())>slots or not valid(final):
                continue
            if all(final[p]==v for p,v in selected.items()):
                assert not any(final[p]>bad[p] for p in names if p not in selected)


for i in range(200):
    check('plain' if i%2 else 'wren')
print('1000 plans checked against all 81 simultaneous assignments per graph')
