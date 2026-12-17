"""Historical reads over immutable deployment records and compact scan masks."""
from bisect import bisect_right
from collections import defaultdict, OrderedDict


class History:
    def __init__(self, fleet):
        self.fleet = fleet
        self.ids = sorted(fleet.advisories)
        self.bits = {i: 1 << n for n, i in enumerate(self.ids)}
        self.ecosystems = defaultdict(int)
        self.severity = [0]*7
        for i, a in fleet.advisories.items():
            bit = self.bits[i]
            self.ecosystems[a['ecosystem']] |= bit
            for n in range(7):
                if a['severity'] & (1 << n):
                    self.severity[n] |= bit
        self.versions = {p: {v: sum(self.bits[i] for i in ids) for v, ids in releases.items()}
                         for p, releases in fleet.coverage.items()}
        self.scans = defaultdict(list)

        self.details = OrderedDict()
        self.parents = defaultdict(int)
        self.names = {}
        self.root_names = {}
        self.edges = {}
        self.catalog_size = -1

    def compile_edges(self):
        # Each release gets a single bit. Scans select one bit per installed
        # package, so all incoming edges can be filtered in one intersection.
        packages = {}
        releases = {}
        for p, versions in self.fleet.ordered.items():
            mask = 0
            for v in versions:
                bit = 1 << len(releases)
                releases[p, v] = bit
                self.names[bit] = p
                mask |= bit
            packages[p] = mask
        self.parents.clear()
        self.root_names.clear()
        self.details.clear()
        for (p, v), bit in releases.items():
            targets = 0
            for q in self.fleet.dependencies.get((p, v), ()):
                self.parents[q] |= bit
                targets |= packages.get(q, 0)
            self.edges.setdefault(p, {})[v] = bit, targets
        self.catalog_size = sum(map(len, self.fleet.ordered.values()))

    def inventory(self, d, n, day):
        key = d, n
        if key in self.details:
            self.details.move_to_end(key)
            return self.details[key]
        installed = required = 0
        for p, v in self.fleet.scans[d][n-1][1].items():
            bit, targets = self.edges[p][v]
            installed |= bit
            required |= targets
        spelling = {(x['ecosystem'], x['package']): x['version']
                    for x in self.fleet.record_at(d, day)['packages']}
        if len(self.details) >= 1024:
            self.details.popitem(last=False)
        self.details[key] = installed, installed & ~required, spelling, {}
        return self.details[key]

    def sources(self, p, installed, roots):
        # Walk only non-root ancestors. Stop on visited nodes even in cycles.
        if not self.parents[p] & installed:
            return [p[1]]
        seen = self.parents[p] & installed
        todo = seen & ~roots
        while todo:
            bit = todo & -todo
            todo ^= bit
            more = self.parents[self.names[bit]] & installed & ~seen
            seen |= more
            todo |= more & ~roots
        key = seen & roots
        if key not in self.root_names:
            names = []
            bits = key
            while bits:
                bit = bits & -bits
                names.append(self.names[bit][1])
                bits ^= bit
            if len(self.root_names) >= 4096:
                self.root_names.clear()
            self.root_names[key] = sorted(names)
        return self.root_names[key]

    def masks(self, d, end):
        masks = self.scans[d]
        scans = self.fleet.scans[d]
        for n in range(len(masks), end):
            mask = 0
            for p, v in scans[n][1].items():
                try:
                    mask |= self.versions[p][v]
                except KeyError:
                    # Releases can arrive after this advisory index was built.
                    bits = sum(self.bits[i] for i in self.fleet.coverage[p][v])
                    self.versions.setdefault(p, {})[v] = bits
                    mask |= bits
            masks.append(mask)
        return masks


class Past:
    def __init__(self, fleet, day, delay):
        if fleet.history is None:
            fleet.history = History(fleet)
        self.index = fleet.history
        self.day = day
        self.published = self.exploited = 0
        self.bands = defaultdict(int)
        for i, a in fleet.advisories.items():
            if a['published_day'] <= day:
                bit = self.index.bits[i]
                self.published |= bit
                if a['exploited_day'] is not None and a['exploited_day'] <= day:
                    self.exploited |= bit
                cutoff = day - delay(a['severity']) - 1
                if a['published_day'] <= cutoff:
                    self.bands[cutoff] |= bit
        self.delay = delay
        self.summary = None

    def deployments(self, team=None, only=None, after='', ecosystem=None):
        fleet = self.index.fleet
        allowed = self.published
        if ecosystem:
            allowed &= self.index.ecosystems[ecosystem]
        if not allowed:
            return
        for d in sorted(fleet.deployments):
            if d < after or (only and only != d) or (team and fleet.deployments[d]['team_id'] != team):
                continue
            scans = fleet.scans[d]
            n = bisect_right(scans, self.day, key=lambda x: x[0])
            if n:
                masks = self.index.masks(d, n)
                active = masks[n-1] & allowed
                if active:
                    yield d, n, masks, active

    def totals(self):
        if self.summary is not None:
            return self.summary
        count = overdue = exploited = risk = 0
        fleet = self.index.fleet
        for d, n, masks, active in self.deployments():
            late = 0
            scans = fleet.scans[d]
            for cutoff, band in self.bands.items():
                # To be overdue the advisory must hold at the cutoff and
                # continuously thereafter, including every same-day rescan.
                j = bisect_right(scans, cutoff, hi=n, key=lambda x: x[0])
                if j:
                    held = active & band
                    for k in range(n-2, j-2, -1):
                        held &= masks[k]
                        if not held:
                            break
                    late |= held
            count += active.bit_count()
            overdue += late.bit_count()
            exploited += (active & self.exploited).bit_count()
            criticality = fleet.record_at(d, self.day)['criticality']
            for b, plane in enumerate(self.index.severity):
                ordinary = active & plane
                flagged = ordinary & self.exploited
                risk += (criticality << b) * (ordinary.bit_count() + 9 * flagged.bit_count()
                        + 4 * (ordinary & late).bit_count() + 36 * (flagged & late).bit_count())
        self.summary = dict(day=self.day, open_exposures=count, overdue=overdue,
                            exploited_open=exploited, risk=risk)
        return self.summary

    def exposures(self, team, only, after, limit, ecosystem):
        fleet = self.index.fleet
        if self.index.catalog_size != sum(map(len, fleet.ordered.values())):
            self.index.compile_edges()
        rows = []
        for d, n, masks, active in self.deployments(team, only, after[0], ecosystem):
            if d == after[0]:
                active &= -1 << bisect_right(self.index.ids, after[1])
            if not active:
                continue
            scans = fleet.scans[d]
            installed, roots, spelling, via = self.index.inventory(d, n, self.day)
            starts = {}
            held = active
            for k in range(n-1, -1, -1):
                remaining = held & masks[k-1] if k else 0
                lost = held ^ remaining
                while lost:
                    bit = lost & -lost
                    starts[bit] = scans[k][0]
                    lost ^= bit
                held = remaining
                if not held:
                    break
            while active:
                if len(rows) == limit:
                    return dict(exposures=rows, has_more=True)
                bit = active & -active
                active ^= bit
                i = self.index.ids[bit.bit_length()-1]
                a = fleet.advisories[i]
                p = a['ecosystem'], a['package']
                if p not in via:
                    via[p] = self.index.sources(p, installed, roots)
                opened = max(starts[bit], a['published_day'])
                due = opened + self.delay(a['severity'])
                rows.append(dict(deployment_id=d, advisory_id=i, ecosystem=p[0], package=p[1],
                                 version=spelling[p], via=via[p], opened_day=opened, fix_by=due,
                                 exploited=bool(bit & self.exploited), overdue=self.day > due))
        return dict(exposures=rows, has_more=False)
