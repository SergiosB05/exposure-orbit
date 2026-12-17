"""Historical reads over immutable deployment records and compact scan masks."""
from bisect import bisect_right
from collections import defaultdict, OrderedDict
from dependencies import sources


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
        self.graphs = OrderedDict()

    def inventory(self, d, n, day):
        # Scans are append-only. A later metadata change cannot change the
        # spelling or dependency graph of this scan, even on the same day.
        key = d, n
        if key in self.details:
            self.details.move_to_end(key)
            return self.details[key]
        running = self.fleet.scans[d][n-1][1]
        pattern = tuple(running.items())
        if pattern in self.graphs:
            self.graphs.move_to_end(pattern)
            via = self.graphs[pattern]
        else:
            via = sources(running, self.fleet.dependencies)
            if len(self.graphs) >= 512:
                self.graphs.popitem(last=False)
            self.graphs[pattern] = via
        spelling = {(x['ecosystem'], x['package']): x['version']
                    for x in self.fleet.record_at(d, day)['packages']}
        if len(self.details) >= 1024:
            self.details.popitem(last=False)
        self.details[key] = via, spelling
        return via, spelling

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
        rows = []
        for d, n, masks, active in self.deployments(team, only, after[0], ecosystem):
            if d == after[0]:
                active &= -1 << bisect_right(self.index.ids, after[1])
            if not active:
                continue
            scans = fleet.scans[d]
            via, spelling = self.index.inventory(d, n, self.day)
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
                opened = max(starts[bit], a['published_day'])
                due = opened + self.delay(a['severity'])
                rows.append(dict(deployment_id=d, advisory_id=i, ecosystem=p[0], package=p[1],
                                 version=spelling[p], via=via[p], opened_day=opened, fix_by=due,
                                 exploited=bool(bit & self.exploited), overdue=self.day > due))
        return dict(exposures=rows, has_more=False)
