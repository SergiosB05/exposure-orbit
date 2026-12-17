"""Historical reads over immutable deployment records and compact scan masks."""
from bisect import bisect_left, bisect_right
from collections import defaultdict, OrderedDict


def package_key(item):
    return item['ecosystem'], item['package']


class History:
    def __init__(self, fleet):
        self.fleet = fleet
        self.ids = sorted(fleet.advisories)
        self.bits = {i: 1 << n for n, i in enumerate(self.ids)}
        self.ecosystems = defaultdict(int)
        for i, a in fleet.advisories.items():
            self.ecosystems[a['ecosystem']] |= self.bits[i]
        self.versions = {p: {v: sum(self.bits[i] for i in ids) for v, ids in releases.items()}
                         for p, releases in fleet.coverage.items()}
        self.scans = defaultdict(list)

        self.streams = {}
        self.graph_masks = defaultdict(list)
        self.compile_changes()
        self.details = OrderedDict()
        self.parents = defaultdict(int)
        self.names = {}
        self.root_names = {}
        self.edges = {}
        self.catalog_size = -1

    def compile_changes(self):
        # Work backwards from current coverage. One shared lookup table per
        # batch avoids a binary search per installed package per scan.
        from model import contains
        events = []
        for i, revisions in self.fleet.revisions.items():
            for previous, (day, seq, a) in zip(revisions, revisions[1:]):
                if a['withdrawn_day'] is not None or previous[2]['ranges'] != a['ranges']:
                    events.append((day, seq, self.bits[i], previous[2]))
        self.changes = []
        table = self.versions
        self.tables = [table]
        events.sort()
        while events:
            day, seq = events[-1][:2]
            before = table.copy()
            touched = {}
            # Consecutive requests on one day have no intervening scan.
            # Remember every bit that ever toggled, even if it ended back
            # where it started. Such an exposure cannot be continuous.
            while events and events[-1][:2] == (day, seq):
                _, _, bit, old = events.pop()
                p = package_key(old)
                for v, mask in before.get(p, {}).items():
                    if bool(mask & bit) != contains(old, v):
                        if p not in touched:
                            before[p] = before[p].copy()
                            touched[p] = defaultdict(int)
                        before[p][v] = mask ^ bit
                        touched[p][v] |= bit
                seq -= 1
            if touched:
                self.changes.append(((day, seq+1), touched))
                self.tables.append(before)
                table = before
        self.changes.reverse()
        self.tables.reverse()
        self.dates = [moment for moment, _ in self.changes]

    def invalidate(self, d):
        self.scans.pop(d, None)
        self.graph_masks.pop(d, None)
        self.streams.pop(d, None)
        for key in list(self.details):
            if key[0] == d:
                del self.details[key]

    def stream(self, d, end, known, read_day):
        # Only backdated scans can lie inside the requested date range but
        # outside the knowledge prefix. Preserve original indices for via.
        scans = self.fleet.scans[d]
        masks = self.masks(d, len(scans) if self.changes else end)
        if known is not None and known < self.fleet.day and self.fleet.late.get(d):
            # A scan dated at or before known-14 must have arrived by
            # known. Find the first omitted scan in the remaining window.
            start = bisect_right(scans, known-14, hi=end, key=lambda x: x[0])
            while start < end and scans[start][3] <= known:
                start += 1
            if start < end:
                return self.prefix(d, scans, masks, start, end, known, read_day)
        if not self.changes:
            return scans, masks, end, end
        days, values, indices = self.merged(d, scans, masks)
        n = bisect_right(days, read_day, key=lambda x: x[0])
        return days, values, n, indices[n-1] if n else 0

    def merged(self, d, scans, masks):
        cached = self.streams.get(d)
        if cached is None or cached[3] != len(scans):
            days, values, indices = [], [], []
            self.extend(scans, masks, days, values, indices, 0, len(scans),
                        None, self.fleet.day, 0, 0)
            cached = self.streams[d] = days, values, indices, len(scans)
        return cached[:3]

    def prefix(self, d, scans, masks, start, end, known, day):
        # The merged events preceding the omitted scan are still correct.
        # Each event carries the one-based index of its latest scan.
        pos = 0
        if self.changes:
            days, values, indices = self.merged(d, scans, masks)
            n = bisect_right(indices, start)
            pos = bisect_left(self.dates, (scans[start][0], scans[start][2]))
        else:
            days, values, n = scans, masks, start
        while end > start and scans[end-1][3] > known:
            end -= 1
        if end == start and (pos == len(self.dates) or self.dates[pos][0] > day):
            return days, values, n, start
        days, values = days[:n], values[:n]
        last = self.extend(scans, masks, days, values, [], start, end, known, day, pos, start)
        return days, values, len(days), last

    def extend(self, scans, masks, days, values, indices, start, end, known, day_limit, pos, last):
        running = scans[last-1][1] if last else {}
        active = values[-1] if values else 0
        # Merge revisions and scans by (day, acceptance sequence). A range
        # can close and reopen an exposure between scans on the same day.
        def advance(moment):
            nonlocal pos, active
            while pos < len(self.changes) and self.dates[pos] < moment:
                (day, _), touched = self.changes[pos]
                pos += 1
                if not last:
                    continue
                changed = added = 0
                table = self.tables[pos]
                for p, versions in touched.items():
                    v = running.get(p)
                    bits = versions.get(v)
                    if bits:
                        changed |= bits
                        added |= table[p][v] & bits
                for state in (active & ~changed, (active & ~changed) | added):
                    if active != state:
                        active = state
                        days.append((day,))
                        values.append(active)
                        indices.append(last)

        for j in range(start, end):
            scan = scans[j]
            if known is not None and scan[3] > known:
                continue
            advance((scan[0], scan[2]))
            running = scan[1]
            last = j+1
            active = masks[j]
            days.append((scan[0],))
            values.append(active)
            indices.append(last)
        advance((day_limit+1, 0))
        return last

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
        self.graph_masks.clear()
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
        if n <= len(self.graph_masks[d]):
            installed, required = self.graph_masks[d][n-1]
        else:
            installed, required = self.graph(self.fleet.scans[d][n-1][1])
        spelling = self.fleet.scans[d][n-1][4]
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

    def graph(self, running):
        installed = required = 0
        for p, v in running.items():
            bit, targets = self.edges[p][v]
            installed |= bit
            required |= targets
        return installed, required

    def masks(self, d, end):
        masks = self.scans[d]
        scans = self.fleet.scans[d]
        for n in range(len(masks), end):
            mask = 0
            day, running, seq, *_ = scans[n]
            table = self.tables[bisect_right(self.dates, (day, seq))]
            for p, v in running.items():
                mask |= table[p][v]
            masks.append(mask)
        return masks


class Past:
    def __init__(self, fleet, day, delay, known=None):
        if fleet.history is None:
            fleet.history = History(fleet)
        self.index = fleet.history
        self.day = day
        self.known = known
        self.advisories = {}
        self.severity = [0]*7
        self.published = self.exploited = 0
        self.bands = defaultdict(int)
        for i, latest in fleet.advisories.items():
            if latest['published_day'] <= day:
                events = fleet.revisions[i]
                a = events[bisect_right(events, day, key=lambda x:x[0])-1][2]
                if a['withdrawn_day'] is not None:
                    continue
                self.advisories[i] = a
                for n in range(7):
                    if a['severity'] & (1 << n):
                        self.severity[n] |= self.index.bits[i]
                bit = self.index.bits[i]
                self.published |= bit
                if (latest['exploited_day'] is not None and latest['exploited_day'] <= day
                        and (known is None or fleet.flagged.get(i, 0) <= known)):
                    self.exploited |= bit
                cutoff = day - delay(a['severity']) - 1
                if a['published_day'] <= cutoff:
                    self.bands[cutoff] |= bit
        # Identical bit planes contribute the same exposure counts.
        weights = defaultdict(int)
        for b, plane in enumerate(self.severity):
            if plane:
                weights[plane] += 1 << b
        self.weights = tuple(weights.items())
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
                scans, masks, n, last = self.index.stream(d, n, self.known, self.day)
                active = masks[n-1] & allowed if n else 0
                if active:
                    yield d, n, masks, active, scans, last

    def totals(self):
        if self.summary is not None:
            return self.summary
        count = overdue = exploited = risk = 0
        fleet = self.index.fleet
        for d, n, masks, active, scans, last in self.deployments():
            late = 0
            count += active.bit_count()
            exploited += (active & self.exploited).bit_count()
            for i in fleet.accepted(d, self.day):
                active &= ~self.index.bits[i]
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
            overdue += late.bit_count()
            criticality = fleet.record_at(d, self.day)['criticality']
            for plane, weight in self.weights:
                ordinary = active & plane
                flagged = ordinary & self.exploited
                risk += criticality * weight * (ordinary.bit_count() + 9 * flagged.bit_count()
                        + 4 * (ordinary & late).bit_count() + 36 * (flagged & late).bit_count())
        self.summary = dict(day=self.day, open_exposures=count, overdue=overdue,
                            exploited_open=exploited, risk=risk)
        return self.summary

    def exposures(self, team, only, after, limit, ecosystem):
        fleet = self.index.fleet
        if self.index.catalog_size != sum(map(len, fleet.ordered.values())):
            self.index.compile_edges()
        rows = []
        for d, n, masks, active, scans, last in self.deployments(team, only, after[0], ecosystem):
            if d == after[0]:
                active &= -1 << bisect_right(self.index.ids, after[1])
            if not active:
                continue
            accepted = fleet.accepted(d, self.day)
            installed, roots, spelling, via = self.index.inventory(d, last, self.day)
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
                a = self.advisories[i]
                p = a['ecosystem'], a['package']
                if p not in via:
                    via[p] = self.index.sources(p, installed, roots)
                opened = max(starts[bit], a['published_day'])
                due = opened + self.delay(a['severity'])
                rows.append(dict(deployment_id=d, advisory_id=i, ecosystem=p[0], package=p[1],
                                 version=spelling[bisect_left(spelling, p, key=package_key)]['version'],
                                 via=via[p], opened_day=opened, fix_by=due,
                                 exploited=bool(bit & self.exploited), accepted_until=accepted.get(i),
                                 overdue=i not in accepted and self.day > due))
        return dict(exposures=rows, has_more=False)
