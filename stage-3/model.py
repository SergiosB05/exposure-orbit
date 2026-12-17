"""Validation and deterministic state transitions. All calls are serialized by the server."""
import re
from history import Past
from dependencies import joint_plan, sources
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


def validate(op, b, legacy=False):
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
    elif op == 'exploited':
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
        self.day = self.floor = 0
        self.dependencies = {}
        self.timeline = {}
        self.scans = defaultdict(list)
        self.past = {}
        self.history = None
        self.via = {}
        self.callers = {}
        self.tokens = {}
        self.used = set()
        self.deployments = {}
        self.running = {}
        self.open = {}
        self.pages = {}
        self.replay_history = None
        self.advisories = {}
        self.by_package = defaultdict(dict)
        self.releases = defaultdict(dict)
        self.yanked = set()
        self.frozen = {}
        self.spelling = defaultdict(dict)
        self.ordered = defaultdict(list)
        self.coverage = defaultdict(dict)
        self.transitions = {}
        self.scan_deltas = {}
        self.last_inventory = {}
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

    @staticmethod
    @lru_cache(2048)
    def inventory(items):
        entries = [pair(*x) for x in items]
        return ({p: v for p, v, _ in entries}, {p: x['version'] for p, _, x in entries},
                [x for _, _, x in sorted(entries)])

    def delta(self, old, new):
        removals, additions = [], []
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
            removals.extend(closed)
            additions.extend(opened)
        return removals, additions

    def scan(self, d, b):
        items = b['packages']
        if self.replay_history is not None:
            cached = getattr(items, 'prepared', None)
            if cached is None:
                entries = getattr(items, 'entries', None)
                if entries is None:
                    entries = [pair(x.get('ecosystem', 'plain'), x['package'], x['version']) for x in items]
                new = {p: v for p, v, _ in entries}
                require(all(v in self.releases.get(p, ()) for p, v in new.items()), 409, 'unknown_release')
                packages = [x for _, _, x in sorted(entries)]
                if hasattr(items, 'entries'):
                    items.prepared = new, packages
            else:
                new, packages = cached
            self.running[d] = new

            return dict(self.deployments[d], packages=packages, last_scan_day=b['day'])
        self.pages.pop(d, None)
        self.via.pop(d, None)
        previous = self.last_inventory.get(d)
        key = id(previous), id(items)
        if key not in self.scan_deltas:
            new, spelling, packages = self.inventory(tuple(
                (x.get('ecosystem', 'plain'), x['package'], x['version']) for x in items))
            require(all(v in self.releases.get(p, ()) for p, v in new.items()), 409, 'unknown_release')
            closed, opened = self.delta(self.running[d], new)
            if len(self.scan_deltas) >= 2048:
                self.scan_deltas.clear()
            # Keep both immutable lists alive for the lifetime of the identity key.
            self.scan_deltas[key] = previous, items, new, spelling, packages, closed, opened
        _, _, new, spelling, packages, closed, opened = self.scan_deltas[key]
        for i in closed:
            del self.open[d][i]
        for i in opened:
            self.open[d][i] = b['day']
        self.last_inventory[d] = items
        self.spelling[d] = spelling
        self.running[d] = new
        return dict(self.deployments[d], packages=packages,
                    last_scan_day=b['day'])

    def finish_replay(self):
        # Plans consult running versions and coverage, never past deadlines.
        # Walk back only until the final open exposures lose continuity.
        for d, history in self.replay_history.items():
            if not history:
                continue
            opened = self.open[d]
            opened.clear()
            self.spelling[d] = {package(x): x['version'] for x in self.deployments[d]['packages']}
            active = {p: self.coverage[p][v] for p, v in self.running[d].items()
                      if self.coverage[p][v]}
            start = history[-1][0]
            for day, inventory in reversed(history[:-1]):
                if not active:
                    break
                for p, ids in list(active.items()):
                    earlier = self.coverage[p].get(inventory.get(p), ())
                    if ids is earlier or ids.issubset(earlier):
                        continue
                    opened.update(dict.fromkeys(ids.difference(earlier), start))
                    common = ids.intersection(earlier)
                    if common:
                        active[p] = common
                    else:
                        del active[p]
                start = day
            for ids in active.values():
                opened.update(dict.fromkeys(ids, start))
            for i, day in opened.items():
                opened[i] = max(day, self.advisories[i]['published_day'])
            for i in [i for i, start in opened.items() if start > self.day]:
                del opened[i]
        self.replay_history = None

    def record_at(self, d, day):
        records = self.timeline[d]
        return records[bisect_right(records, day, key=lambda x: x[0]) - 1][1]

    def at(self, day):
        if day == self.day:
            return self
        if day not in self.past:
            if len(self.past) >= 180:
                self.past.pop(next(iter(self.past)))
            self.past[day] = Past(self, day, delay)
        return self.past[day]

    def exposures(self, team, only, after, limit, ecosystem):
        rows = []
        for d in sorted(self.deployments):
            if (only and only != d) or (team and self.deployments[d]['team_id'] != team) or d < after[0]:
                continue
            if d not in self.pages:
                ids = sorted(self.open[d])
                pages = {None: ids}
                for i in ids:
                    pages.setdefault(self.advisories[i]['ecosystem'], []).append(i)
                self.pages[d] = pages
            for i in self.pages[d].get(ecosystem, ()):
                if (d, i) <= after:
                    continue
                if len(rows) == limit:
                    return dict(exposures=rows, has_more=True)
                a = self.advisories[i]
                start = self.open[d][i]
                due = start + delay(a['severity'])
                p = package(a)
                if d not in self.via:
                    self.via[d] = sources(self.running[d], self.dependencies)
                rows.append(dict(deployment_id=d, advisory_id=i, via=self.via[d][p], ecosystem=p[0], package=p[1], version=self.spelling[d][p],
                                 opened_day=start, fix_by=due, exploited=a['exploited_day'] is not None and a['exploited_day'] <= self.day,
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
                    flagged = a['exploited_day'] is not None and a['exploited_day'] <= self.day
                    exploited += flagged
                    risk += criticality * a['severity'] * (10 if flagged else 1) * (5 if late else 1)
            self.summary = dict(day=self.day, open_exposures=count, overdue=overdue,
                                exploited_open=exploited, risk=risk)
        return self.summary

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
        return profiles, {v: n for n, v in enumerate(versions)}, [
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
            span = min((w - day) % 7 or 7 for w in dep['windows'])
            for p, current in self.running[d].items():
                if not self.coverage[p][current]:
                    continue
                if p not in self.index:
                    self.index[p] = self.upgrade_index(p)
                profiles, positions, ranked, cache = self.index[p]
                if current not in cache:
                    pos = positions[current]
                    risk, active = profiles[pos]
                    cache[current] = next(((risk - cost, v) for n, v, cost, safe in ranked
                                           if n > pos and active & safe), None)
                best = cache[current]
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
                    v = next((t for t in chosen.get(p, ()) if t > current and
                              not self.coverage[p][current].issubset(self.coverage[p][t])), None)
                    if v is None:
                        continue
                upgrades.append(dict(deployment_id=d, ecosystem=p[0], package=p[1],
                                     version=self.releases[p][v]))
        return upgrades

    def apply(self, op, target, b, team):
        day = b['day']
        require(day >= self.day, 409, 'stale_time')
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
            self.releases[p][v] = b['version']
            self.index.pop(p, None)
            insort(self.ordered[p], v)
            self.coverage[p][v] = {i for i, a in self.by_package[p].items() if contains(a, v)}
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
            a = dict(b, ecosystem=p[0], published_day=day, exploited_day=None)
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
            self.transitions.clear()
            self.scan_deltas.clear()
            for d, packages in self.running.items():
                if p in packages and i in self.affected(p, packages[p]):
                    self.pages.pop(d, None)
                    self.open[d][i] = day
            return 201, {'advisory': a}
        if op == 'exploited':
            a = self.advisories[target]
            require(a['exploited_day'] is None, 409, 'already_exploited')
            self.index.pop(package(a), None)
            self.advisories[target] = self.by_package[package(a)][target] = dict(a, exploited_day=day)
            return 200, {'advisory': self.advisories[target]}
        if op == 'plans':
            require(day not in self.planned, 409, 'already_planned')
            upgrades = self.plan(day, b['slots'])
            plan = dict(b, upgrades=upgrades)
            self.planned.add(day)
            return 201, {'plan': plan}
        if op == 'scans':
            dep = self.scan(target, b)
            self.scans[target].append((day, self.running[target]))
        else:
            dep = dict(self.deployments[target], **{k: v for k, v in b.items() if k != 'day'})
        self.timeline[target].append((day, dep))
        self.deployments[target] = dep
        return 200, {'deployment': dep}
