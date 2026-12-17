"""Validation and deterministic state transitions. All calls are serialized by the server."""
import re
from history import History, Past
from dependencies import joint_plan
from bisect import bisect_left, bisect_right, insort
from collections import defaultdict
from functools import lru_cache
from versions import ECOSYSTEMS, version

ID = re.compile(r'[A-Za-z0-9_.:-]{1,64}')
PACKAGE = re.compile(r'[a-z0-9][a-z0-9-]{0,63}')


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


def package(x):
    return x.get('ecosystem', 'plain'), x['package']


def checked(eco, v):
    require(type(v) is str)
    try:
        return version(eco, v)
    except ValueError:
        raise Error(422, 'validation_failed')


@lru_cache(32768)
def pair(eco, name, v):
    require(eco in ECOSYSTEMS)
    string(name, PACKAGE)
    return (eco, name), checked(eco, v), dict(ecosystem=eco, package=name, version=v)


@lru_cache(32768)
def implicit_pair(name, v):
    return {'package': name, 'version': v}


def validate(op, b, legacy=False, advisory=None):
    require(type(b) is dict and 'day' in b)
    number(b['day'])
    if op == 'freezes':
        fields(b, 'day deployment_id from until')
        string(b['deployment_id'], ID)
        number(b['from'], b['day'])
        number(b['until'], b['from'])
    elif op == 'tokens':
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
    elif op == 'acceptances':
        fields(b, 'day deployment_id advisory_id until')
        string(b['deployment_id'], ID)
        string(b['advisory_id'], ID)
        number(b['until'], b['day'])
    elif op == 'amendments':
        require(b.keys() <= {'day', 'ranges', 'severity'} and len(b) >= 2)
        if 'severity' in b:
            number(b['severity'], 0, 100)
        if 'ranges' in b:
            # Unknown paths are refused before body checks. Validate their
            # structural fields for replay even when no ecosystem exists yet.
            require(1 <= len(array(b['ranges'])) <= 10)
            for r in b['ranges']:
                fields(r, 'introduced fixed')
                if advisory:
                    lo, hi = (checked(advisory['ecosystem'], x) if x is not None else None
                              for x in (r['introduced'], r['fixed']))
                    require(lo is None or hi is None or lo < hi)
    elif op == 'exploited' and 'since' in b:
        fields(b, 'day since')
        number(b['since'], 0, b['day'])
    elif op in ('withdrawal', 'exploited'):
        fields(b, 'day')
    elif op == 'advisories':
        fields(b, 'day package advisory_id ranges severity likelihood' +
               (' ecosystem' if not legacy and 'ecosystem' in b else ''))
        eco = package(b)[0]
        require(eco in ECOSYSTEMS)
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
                    checked(eco, v)
            require(not lo or not hi or version(eco, lo) < version(eco, hi))
    else:
        if op == 'scans':
            fields(b, 'day packages')
            pairs = array(b['packages'])
        else:
            requirements = op == 'releases' and 'requires' in b
            fields(b, 'day package version' + (' ecosystem' if not legacy and 'ecosystem' in b else '')
                   + (' requires' if requirements else ''))
            if requirements:
                require(len(array(b['requires'])) <= 10)
                eco = package(b)[0]
                require(eco in ECOSYSTEMS)
                names = set()
                for req in b['requires']:
                    fields(req, 'package range')
                    name = req['package']
                    string(name, PACKAGE)
                    require(name != b['package'] and name not in names)
                    names.add(name)
                    r = req['range']
                    fields(r, 'introduced fixed')
                    lo, hi = (checked(eco, x) if x is not None else None
                              for x in (r['introduced'], r['fixed']))
                    require(lo is None or hi is None or lo < hi)
            pairs = [b]
        seen = set()
        for index, item in enumerate(pairs):
            require(type(item) is dict and 'package' in item and 'version' in item)
            explicit = 'ecosystem' in item
            if op == 'scans':
                require(len(item) == 2 + explicit and not (legacy and explicit))
            eco, name = package(item)
            v = item['version']
            require(type(eco) is str and type(name) is str and type(v) is str)
            p, _, record = pair(eco, name, v)
            require(p not in seen)
            seen.add(p)
            if op == 'scans':
                pairs[index] = record if explicit else implicit_pair(name, v)


def delay(s):
    return 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180


def contains(a, v):
    n = v
    eco = a['ecosystem']
    return any((not r['introduced'] or version(eco, r['introduced']) <= n)
               and (not r['fixed'] or n < version(eco, r['fixed'])) for r in a['ranges'])


def weight(a, overdue):
    return a['severity'] * (10 if a['exploited_day'] is not None else 1) * (5 if overdue else 1)


class Fleet:
    def __init__(self, reset):
        fields(reset, 'teams deployments feed_token scanner_token ops_token')
        self.day = self.floor = self.origin = self.sequence = 0
        self.stage = 4
        self.revisions = defaultdict(list)
        self.flagged = {}
        self.acceptances = defaultdict(dict)
        self.late = defaultdict(list)
        self.dependencies = {}
        self.timeline = {}
        self.scans = defaultdict(list)
        self.past = {}
        self.history = None
        self.callers = {}
        self.tokens = {}
        self.used = set()
        self.deployments = {}
        self.running = {}
        self.replay_history = None
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.releases = defaultdict(dict)
        self.yanked = set()
        self.frozen = {}
        self.ordered = defaultdict(list)
        self.coverage = defaultdict(dict)
        self.index = {}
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
            self.timeline[d] = [(0, self.deployments[d])]
            self.running[d] = {}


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

    @staticmethod
    @lru_cache(2048)
    def inventory(items):
        entries = [pair(*x) for x in items]
        return ({p: v for p, v, _ in entries},
                [x for _, _, x in sorted(entries)])

    def scan(self, d, b):
        items = b['packages']
        if self.replay_history is not None:
            cached = getattr(items, 'prepared', None)
            if cached is None:
                entries = getattr(items, 'entries', None)
                if entries is None:
                    entries = [pair(x.get('ecosystem', 'plain'), x['package'], x['version']) for x in items]
                    new = {p: v for p, v, _ in entries}
                else:
                    new = items.running
                require(all(v in self.releases.get(p, ()) for p, v in new.items()), 409, 'unknown_release')
                packages = [x for _, _, x in sorted(entries)]
                if hasattr(items, 'entries'):
                    items.prepared = new, packages
            else:
                new, packages = cached
        else:
            new, packages = self.inventory(tuple(
                (x.get('ecosystem', 'plain'), x['package'], x['version']) for x in items))
            require(all(v in self.releases.get(p, ()) for p, v in new.items()), 409, 'unknown_release')
        day = b['day']
        scans = self.scans[d]
        entry = day, new, self.sequence, max(self.day, day), packages
        if day < self.day:
            self.late[d].append((day, self.day))
        if scans and day < scans[-1][0]:
            scans.insert(bisect_right(scans, day, key=lambda x: x[0]), entry)
            if self.history:
                self.history.invalidate(d)
        else:
            scans.append(entry)
            self.running[d] = new
            self.deployments[d] = dict(self.deployments[d], packages=packages, last_scan_day=day)
        return self.deployments[d]

    def finish_replay(self):
        self.replay_history = None
        # Rebuild compact masks during recovery to keep the first batch of
        # historical reads within the ordinary request deadline.
        if self.dependencies or sum(map(len, self.scans.values())) > 3000:
            self.history = History(self)
            if self.dependencies:
                self.history.compile_edges()
            for d, scans in self.scans.items():
                self.history.stream(d, len(scans), None, self.day)
                if self.dependencies:
                    self.history.graph_masks[d] = [self.history.graph(x[1]) for x in scans]

    def record_at(self, d, day):
        records = self.timeline[d]
        metadata = records[bisect_right(records, day, key=lambda x: x[0]) - 1][1]
        scans = self.scans[d]
        n = bisect_right(scans, day, key=lambda x: x[0])
        return dict(metadata, packages=scans[n-1][4] if n else [],
                    last_scan_day=scans[n-1][0] if n else None)

    def at(self, day, known=None):
        key = day, known
        if key not in self.past:
            if len(self.past) >= 180:
                self.past.pop(next(iter(self.past)))
            self.past[key] = Past(self, day, delay, known)
        return self.past[key]

    def totals(self):
        return self.at(self.day).totals()

    def accepted(self, d, day):
        return {i: until for i, periods in self.acceptances.get(d, {}).items()
                if (until := max((end for start, end in periods if start <= day <= end),
                                 default=None)) is not None}

    def upgrade_index(self, p):
        # Sweep releases once. Membership changes only at range boundaries.
        # Each advisory gets a bit so a single AND tests whether a fix exists.
        bits = {i: 1 << n for n, i in enumerate(self.by_package[p])}
        values = {i: weight(a, False) for i, a in self.by_package[p].items()}
        versions = self.ordered[p]
        previous = frozenset()
        mask = risk = 0
        profiles = []
        for v in versions:
            current = self.coverage[p][v]
            for i in previous - current:
                mask ^= bits[i]
                risk -= values[i]
            for i in current - previous:
                mask |= bits[i]
                risk += values[i]
            profiles.append((risk, mask))
            previous = current
        # For each coverage pattern only the newest target can be needed.
        newest = {mask: n for n, (_, mask) in enumerate(profiles)
                  if (p, versions[n]) not in self.yanked}
        ranked = sorted(newest.values(), key=lambda n: (profiles[n][0], profiles[n][1].bit_count(), -n))
        return bits, profiles, {v: n for n, v in enumerate(versions)}, [
            (n, versions[n], profiles[n][0], ~profiles[n][1]) for n in ranked], {}

    def plan(self, day, slots):
        if not slots:
            return []
        if self.dependencies:
            return joint_plan(self, day, slots)
        choices = []
        for d, dep in self.deployments.items():
            if day % 7 not in dep['windows'] or any(lo <= day <= hi for lo, hi in self.frozen.get(d, ())):
                continue
            accepted = self.accepted(d, day).keys()
            span = min((w - day) % 7 or 7 for w in dep['windows'])
            for p, current in self.running[d].items():
                if not self.coverage[p][current]:
                    continue
                if p not in self.index:
                    self.index[p] = self.upgrade_index(p)
                bits, profiles, positions, ranked, cache = self.index[p]
                pos = positions[current]
                risk, active = profiles[pos]
                if accepted:
                    for i in accepted:
                        active &= ~bits.get(i, 0)
                if not active:
                    continue
                key = current, active
                if key not in cache:
                    cache[key] = next(((risk - cost, v) for n, v, cost, safe in ranked
                                           if n > pos and active & safe), None)
                best = cache[key]
                if best:
                    gain, v = best
                    choices.append((-gain * span * dep['criticality'], d, p, v))
        if all(x[2][0] == 'plain' for x in choices):
            return [dict(deployment_id=d, ecosystem=p[0], package=p[1], version=self.releases[p][v])
                    for _, d, p, v in sorted(choices)[:slots]]
        # Buy the highest-value groups, then include any other deployment
        # that can close an exposure with a target already paid for.
        groups = defaultdict(list)
        for cost, d, p, v in choices:
            groups[p, v, d if p[0] == 'plain' else None].append((cost, d, p, v))
        ranked = sorted(groups.values(), key=lambda g: (sum(x[0] for x in g), g[0][1], g[0][2]))
        chosen = defaultdict(list)
        upgrades = []
        for n, group in enumerate(ranked):
            for _, d, p, v in group:
                if n < slots:
                    if p[0] != 'plain' and v not in chosen[p]:
                        chosen[p].append(v)
                else:
                    current = self.running[d][p]
                    active = self.coverage[p][current] - self.accepted(d, day).keys()
                    v = next((t for t in chosen.get(p, ()) if t > current and
                              not active.issubset(self.coverage[p][t])), None)
                    if v is None:
                        continue
                upgrades.append(dict(deployment_id=d, ecosystem=p[0], package=p[1],
                                     version=self.releases[p][v]))
        return upgrades

    def apply(self, op, target, b, team):
        day = b['day']
        earliest = max(self.origin, self.day - 14) if op == 'scans' and self.stage == 4 else self.day
        require(day >= earliest, 409, 'stale_time')
        self.sequence += 1
        self.past.clear()
        if op == 'acceptances':
            d, i = b['deployment_id'], b['advisory_id']
            self.deployment(d, team)
            a = self.advisories.get(i)
            require(a and i in self.coverage[package(a)].get(self.running[d].get(package(a)), ()),
                    409, 'not_exposed')
            self.acceptances[d].setdefault(i, []).append((day, b['until']))
            return 201, {'acceptance': dict(deployment_id=d, advisory_id=i, until=b['until'], **{'from': day})}
        if op == 'tokens':
            caller = (b.get('role', 'team'), b.get('team_id'))
            found(caller in self.tokens)
            require(b['token'] not in self.used, 409, 'token_taken')
            del self.callers[self.tokens.pop(caller)]
            self.rotate(caller, b['token'])
            return 200, {'token': {k: v for k, v in b.items() if k != 'token'}}
        if op == 'freezes':
            d = b['deployment_id']
            self.deployment(d, team)
            self.frozen.setdefault(d, []).append((b['from'], b['until']))
            return 201, {'freeze': b}
        if op in ('releases', 'yanks'):
            p = package(b)
            v = version(p[0], b['version'])
            if op == 'yanks':
                require(v in self.releases.get(p, ()), 409, 'unknown_release')
                require((p, v) not in self.yanked, 409, 'already_yanked')
                self.yanked.add((p, v))
                self.index.pop(p, None)
                return 200, {'yank': dict(b, ecosystem=p[0], version=self.releases[p][v])}
            require(v not in self.releases[p], 409, 'already_released')
            # A late scan can name this release before an amendment.
            self.history = None
            self.releases[p][v] = b['version']
            self.index.pop(p, None)
            insort(self.ordered[p], v)
            self.coverage[p][v] = {i for i, a in self.by_package[p].items() if a['withdrawn_day'] is None and contains(a, v)}
            reqs = b.get('requires', [])
            if reqs:
                self.dependencies[p, v] = {
                    (p[0], req['package']): tuple(version(p[0], req['range'][k])
                        if req['range'][k] is not None else None for k in ('introduced', 'fixed'))
                    for req in reqs}
            return 201, {'release': dict(b, ecosystem=p[0], requires=reqs)}
        if op == 'advisories':
            i, p = b['advisory_id'], package(b)
            require(i not in self.advisories, 409, 'already_exists')
            self.index.pop(p, None)
            self.history = None
            self.past.clear()
            a = dict(b, ecosystem=p[0], published_day=day, exploited_day=None, amended_day=None, withdrawn_day=None)
            del a['day']
            self.advisories[i] = self.by_package[p][i] = a
            ordered = self.ordered[p]
            intervals = []
            for r in a['ranges']:
                lo, hi = r['introduced'], r['fixed']
                intervals.append((bisect_left(ordered, version(p[0], lo)) if lo else 0,
                                  bisect_left(ordered, version(p[0], hi)) if hi else len(ordered)))
            end = 0
            for start, stop in sorted(intervals):
                for v in ordered[max(start, end):stop]:
                    self.coverage[p][v].add(i)
                end = max(end, stop)
            self.revisions[i].append((day, self.sequence, a))
            return 201, {'advisory': a}
        if op in ('amendments', 'withdrawal', 'exploited'):
            a = self.advisories[target]
            require(a['withdrawn_day'] is None, 409, 'withdrawn')
            p = package(a)
            if op == 'exploited':
                require(a['exploited_day'] is None, 409, 'already_exploited')
                since = b.get('since', day)
                require(since >= a['published_day'], 409, 'before_publication')
                self.flagged[target] = day
                a = dict(a, exploited_day=since)
            else:
                if op == 'withdrawal':
                    a = dict(a, withdrawn_day=day)
                else:
                    a = dict(a, amended_day=day, **{k: v for k, v in b.items() if k != 'day'})
                self.revisions[target].append((day, self.sequence, a))
                # Severity changes affect the read-day deadline and weight
                # but leave all compiled exposure intervals intact.
                if op == 'withdrawal' or 'ranges' in b:
                    self.history = None
                    for v, ids in self.coverage[p].items():
                        if op != 'withdrawal' and contains(a, v):
                            ids.add(target)
                        else:
                            ids.discard(target)
            self.index.pop(p, None)
            self.advisories[target] = self.by_package[p][target] = a
            return 200, {'advisory': a}
        if op == 'plans':
            require(day not in self.planned, 409, 'already_planned')
            upgrades = self.plan(day, b['slots'])
            plan = dict(b, upgrades=upgrades)
            self.planned.add(day)
            return 201, {'plan': plan}
        if op == 'scans':
            return 200, {'deployment': self.scan(target, b)}
        dep = dict(self.deployments[target], **{k: v for k, v in b.items() if k != 'day'})
        self.timeline[target].append((day, dep))
        self.deployments[target] = dep
        return 200, {'deployment': dep}
