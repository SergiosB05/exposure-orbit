"""Validation and deterministic state transitions. All calls are serialized by the server."""
import re
from collections import defaultdict
from functools import lru_cache

ID = re.compile(r'[A-Za-z0-9_.:-]{1,64}')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')
VERSION = re.compile(r'(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}')


class Error(Exception):
    def __init__(self, status, code):
        self.result = status, {'error': {'code': code, 'message': code.replace('_', ' ')}}


def require(ok, status=422, code='validation_failed'):
    if not ok:
        raise Error(status, code)


def found(ok):
    require(ok, 404, 'not_found')


def fields(obj, names):
    require(type(obj) is dict and obj.keys() == set(names.split()))


def string(value, pattern=None):
    require(type(value) is str and value and (pattern is None or pattern.fullmatch(value)))
    value.encode()


def number(value, low=0, high=None):
    require(type(value) is int and value >= low and (high is None or value <= high))


def array(value):
    require(type(value) is list)
    return value


def settings(obj):
    if 'criticality' in obj:
        number(obj['criticality'], 1, 5)
    if 'windows' in obj:
        w = array(obj['windows'])
        for day in w:
            number(day, 0, 6)
        require(w and len(set(w)) == len(w))


@lru_cache(8192)
def version(v):
    return tuple(map(int, v.split('.')))


@lru_cache(8192)
def released_pair(p, v):
    string(p, PACKAGE)
    string(v, VERSION)
    return {'package': p, 'version': v}


def validate(op, b):
    require(type(b) is dict and 'day' in b)
    number(b['day'])
    if op == 'tokens':
        if 'role' in b:
            fields(b, 'day token role')
            require(b['role'] in ('feed', 'scanner'))
        else:
            fields(b, 'day token team_id')
            string(b['team_id'], ID)
        string(b['token'])
    elif op == 'changes':
        require(b.keys() <= {'day', 'criticality', 'windows'} and len(b) >= 2)
        settings(b)
    elif op == 'plans':
        fields(b, 'day slots')
        number(b['slots'], 0, 1000)
    elif op == 'exploited':
        fields(b, 'day')
    elif op == 'advisories':
        fields(b, 'day package advisory_id ranges severity likelihood')
        string(b['package'], PACKAGE)
        string(b['advisory_id'], ID)
        number(b['severity'], 0, 100)
        number(b['likelihood'], 0, 1000)
        require(1 <= len(array(b['ranges'])) <= 10)
        for r in b['ranges']:
            fields(r, 'introduced fixed')
            lo, hi = r['introduced'], r['fixed']
            for v in (lo, hi):
                if v is not None:
                    string(v, VERSION)
            require(not lo or not hi or version(lo) < version(hi))
    else:
        if op == 'scans':
            fields(b, 'day packages')
            pairs = array(b['packages'])
        else:
            fields(b, 'day package version')
            pairs = [b]
        seen = set()
        for index, pair in enumerate(pairs):
            if op == 'scans':
                require(type(pair) is dict and len(pair) == 2 and 'package' in pair and 'version' in pair)
            require(type(pair['package']) is str and type(pair['version']) is str)
            pairs[index] = released_pair(pair['package'], pair['version'])
            require(pair['package'] not in seen)
            seen.add(pair['package'])


def delay(s):
    return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180


def contains(a, v):
    n = version(v)
    return any((not r['introduced'] or version(r['introduced']) <= n)
               and (not r['fixed'] or n < version(r['fixed'])) for r in a['ranges'])


def weight(a, overdue):
    return a['severity'] * (10 if a['exploited_day'] is not None else 1) * (5 if overdue else 1)


class Fleet:
    def __init__(self, reset):
        fields(reset, 'teams deployments feed_token scanner_token ops_token')
        self.day = 0
        self.callers = {}
        self.tokens = {}
        self.used = set()
        self.deployments = {}
        self.running = {}
        self.open = {}
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.releases = defaultdict(set)
        self.coverage = defaultdict(dict)
        self.transitions = {}
        self.planned = set()
        self.responses = {}
        self.summary = None
        for role in ('feed', 'scanner', 'ops'):
            self.rotate((role, None), reset[role + '_token'])
        for team in array(reset['teams']):
            fields(team, 'team_id token')
            string(team['team_id'], ID)
            self.rotate(('team', team['team_id']), team['token'])
        for dep in array(reset['deployments']):
            fields(dep, 'deployment_id team_id criticality windows')
            d = dep['deployment_id']
            string(d, ID)
            string(dep['team_id'], ID)
            require(d not in self.deployments and ('team', dep['team_id']) in self.tokens)
            settings(dep)
            self.deployments[d] = dict(dep, packages=[], last_scan_day=None)
            self.running[d] = {}
            self.open[d] = {}

    def rotate(self, caller, token):
        string(token)
        require(token not in self.used and caller not in self.tokens)
        self.used.add(token)
        self.tokens[caller] = token
        self.callers[token] = caller

    def deployment(self, d, team):
        dep = self.deployments.get(d)
        found(dep and (team is None or dep['team_id'] == team))
        return dep

    def affected(self, p, v):
        return self.coverage[p][v]

    def scan(self, d, b):
        new = {x['package']: x['version'] for x in b['packages']}
        require(all(v in self.releases.get(p, ()) for p, v in new.items()), 409, 'unknown_release')
        old = self.running[d]
        for p in old.keys() | new.keys():
            if old.get(p) == new.get(p):
                continue
            transition = p, old.get(p), new.get(p)
            if transition not in self.transitions:
                before = self.affected(p, old[p]) if p in old else frozenset()
                after = self.affected(p, new[p]) if p in new else frozenset()
                if len(self.transitions) >= 16384:
                    self.transitions.clear()
                self.transitions[transition] = before - after, after - before
            closed, opened = self.transitions[transition]
            for i in closed:
                del self.open[d][i]
            for i in opened:
                self.open[d][i] = b['day']
        self.running[d] = new
        return dict(self.deployments[d], packages=sorted(b['packages'], key=lambda x: x['package']),
                    last_scan_day=b['day'])

    def exposures(self, team, only, after, limit):
        rows = []
        for d in sorted(self.deployments):
            if (only and only != d) or (team and self.deployments[d]['team_id'] != team) or d < after[0]:
                continue
            for i in sorted(self.open[d]):
                if (d, i) <= after:
                    continue
                if len(rows) == limit:
                    return dict(exposures=rows, has_more=True)
                a = self.advisories[i]
                start = self.open[d][i]
                due = start + delay(a['severity'])
                p = a['package']
                rows.append(dict(deployment_id=d, advisory_id=i, package=p, version=self.running[d][p],
                                 opened_day=start, fix_by=due, exploited=a['exploited_day'] is not None,
                                 overdue=self.day > due))
        return dict(exposures=rows, has_more=False)

    def totals(self):
        if self.summary is None:
            risk = overdue = exploited = count = 0
            for d, opened in self.open.items():
                count += len(opened)
                criticality = self.deployments[d]['criticality']
                for i, start in opened.items():
                    a = self.advisories[i]
                    late = self.day > start + delay(a['severity'])
                    overdue += late
                    exploited += a['exploited_day'] is not None
                    risk += criticality * weight(a, late)
            self.summary = dict(day=self.day, open_exposures=count, overdue=overdue,
                                exploited_open=exploited, risk=risk)
        return self.summary

    def plan(self, day, slots):
        if not slots:
            return []
        choices = []
        # Score the risk avoided until the next window, charging for newly opened advisories.
        candidates = {}
        rankings = {}
        for d, dep in self.deployments.items():
            if day % 7 not in dep['windows']:
                continue
            span = min((w - day) % 7 or 7 for w in dep['windows'])
            for p, current in self.running[d].items():
                active = self.affected(p, current)
                if not active:
                    continue
                key = (p, current)
                if key not in candidates:
                    options = {}
                    for v in sorted(self.releases[p], key=version, reverse=True):
                        if version(v) <= version(current):
                            break
                        remaining = self.affected(p, v)
                        if not remaining:
                            # A complete fix dominates any partial fix.
                            options = {remaining: v}
                            break
                        if not active.issubset(remaining):
                            options.setdefault(remaining, v)
                    candidates[key] = options
                if not candidates[key]:
                    continue
                profile = (key, span, tuple(self.open[d][i] for i in active))
                if profile in rankings:
                    gain, v = rankings[profile]
                    choices.append((-gain * dep['criticality'], d, p, v))
                    continue
                best = None
                for remaining, v in candidates[key].items():
                    gain = 0
                    for i in active - remaining:
                        a = self.advisories[i]
                        due = self.open[d][i] + delay(a['severity'])
                        late = min(span, max(0, day + span - 1 - due))
                        gain += weight(a, False) * (span + 4 * late)
                    gain -= span * sum(weight(self.advisories[i], False) for i in remaining - active)
                    score = (gain, len(active - remaining), version(v))
                    if best is None or score > best[0]:
                        best = score, v
                if best:
                    rankings[profile] = best[0][0], best[1]
                    choices.append((-best[0][0] * dep['criticality'], d, p, best[1]))
        return [dict(deployment_id=d, package=p, version=v)
                for _, d, p, v in sorted(choices)[:slots]]

    def apply(self, op, target, b, saved_upgrades=None):
        day = b['day']
        require(day >= self.day, 409, 'stale_time')
        if op == 'tokens':
            caller = (b.get('role', 'team'), b.get('team_id'))
            found(caller in self.tokens)
            require(b['token'] not in self.used, 409, 'token_taken')
            del self.callers[self.tokens.pop(caller)]
            self.rotate(caller, b['token'])
            return 200, {'token': {k: v for k, v in b.items() if k != 'token'}}
        if op == 'releases':
            versions = self.releases[b['package']]
            require(b['version'] not in versions, 409, 'already_released')
            versions.add(b['version'])
            p, v = b['package'], b['version']
            self.coverage[p][v] = frozenset(i for i, a in self.by_package[p].items() if contains(a, v))
            return 201, {'release': b}
        if op == 'advisories':
            i, p = b['advisory_id'], b['package']
            require(i not in self.advisories, 409, 'already_exists')
            a = dict(b, published_day=day, exploited_day=None)
            del a['day']
            self.advisories[i] = self.by_package[p][i] = a
            for v in self.coverage[p]:
                if contains(a, v):
                    self.coverage[p][v] |= {i}
            self.transitions.clear()
            for d, packages in self.running.items():
                if p in packages and i in self.affected(p, packages[p]):
                    self.open[d][i] = day
            return 201, {'advisory': a}
        if op == 'exploited':
            a = self.advisories[target]
            require(a['exploited_day'] is None, 409, 'already_exploited')
            self.advisories[target] = self.by_package[a['package']][target] = dict(a, exploited_day=day)
            return 200, {'advisory': self.advisories[target]}
        if op == 'plans':
            require(day not in self.planned, 409, 'already_planned')
            upgrades = self.plan(day, b['slots']) if saved_upgrades is None else saved_upgrades
            plan = dict(b, upgrades=upgrades)
            self.planned.add(day)
            return 201, {'plan': plan}
        if op == 'scans':
            dep = self.scan(target, b)
        else:
            dep = dict(self.deployments[target], **{k: v for k, v in b.items() if k != 'day'})
        self.deployments[target] = dep
        return 200, {'deployment': dep}
