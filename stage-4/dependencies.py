"""Installed dependency graphs and simultaneous patch selection."""
from collections import defaultdict
from bisect import bisect_left, bisect_right


def sources(running, requirements):
    edges = {p: requirements.get((p, v), {}).keys() & running.keys() for p, v in running.items()}
    roots = set(running).difference(*edges.values())
    via = {p: [] for p in running}
    for root in sorted(roots):
        todo, seen = [root], set()
        while todo:
            p = todo.pop()
            if p not in seen:
                seen.add(p)
                via[p].append(root[1])
                todo.extend(edges[p] - seen)
    return via


def holds(bounds, v):
    low, high = bounds
    return v is not None and (low is None or v >= low) and (high is None or v < high)


class Constraints:
    """Compile both directions of each requirement for a single inventory."""
    def __init__(self, deps, installed, options):
        self.versions = {p: [v, *options.get(p, ())] for p, v in installed.items()}
        self.domains = {}
        self.edges = {}
        self.incoming = defaultdict(dict)
        for p, versions in self.versions.items():
            mask = 1  # Unchanged packages may have broken requirements.
            for i, v in enumerate(versions):
                edges = deps.get((p, v), {})
                if i and any(q not in installed for q in edges):
                    continue
                mask |= 1 << i
                self.edges[p, v] = edges
                for q, bounds in edges.items():
                    self.incoming[q].setdefault((p, bounds), 0)
                    self.incoming[q][p, bounds] |= 1 << i
            self.domains[p] = mask
        self.compiled = {}
        self.ranges = {}

    def restrict(self, p, v):
        if (p, v) not in self.compiled:
            allowed = {}
            for q, bounds in self.edges[p, v].items():
                if (q, bounds) not in self.ranges:
                    self.ranges[q, bounds] = sum(1 << i for i, t in enumerate(self.versions[q])
                                                 if holds(bounds, t))
                allowed[q] = self.ranges[q, bounds]
            for (q, bounds), mask in self.incoming[p].items():
                if not holds(bounds, v):
                    allowed[q] = allowed.get(q, self.domains[q]) & ~mask
            self.compiled[p, v] = allowed
        return self.compiled[p, v]

    def extend(self, fixed, root, targets, paid, budget):
        # Assigning a target narrows every unassigned neighbour in both
        # directions. Once its installed bit disappears a move is mandatory.
        selected = fixed.copy()
        domains = self.domains.copy()
        for p, v in fixed.items():
            del domains[p]
            for q, mask in self.restrict(p, v).items():
                if q in domains:
                    domains[q] &= mask
        domains[root] &= targets
        failed = set()

        def search(current, left):
            # All constraints on the remaining variables are captured in
            # their masks. Equivalent partial assignments share failures.
            key = left, tuple(current.items())
            if key in failed:
                return None
            forced = [q for q, mask in current.items() if not mask & 1]
            if not forced:
                return selected
            p = min(forced, key=lambda q: (current[q].bit_count(), q))
            if current[p] and (p[0] != 'plain' or len(forced) <= left):
                choices = current[p]
                while choices:
                    bit = choices & -choices
                    choices ^= bit
                    v = self.versions[p][bit.bit_length()-1]
                    cost = int(p[0] == 'plain' or (p, v) not in paid)
                    if cost > left:
                        continue
                    child = current.copy()
                    del child[p]
                    for q, mask in self.restrict(p, v).items():
                        if q in child:
                            child[q] &= mask
                    selected[p] = v
                    if search(child, left-cost):
                        return selected
                    del selected[p]
            if len(failed) < 8192:
                failed.add(key)
            return None

        return search(domains, budget)


def joint_plan(fleet, day, slots):
    # Score the net severity removed through the next available window.
    risk = {i: a['severity'] * (10 if a['exploited_day'] is not None else 1)
            for i, a in fleet.advisories.items()}
    options, fixes, costs = {}, {}, {}
    boundaries = defaultdict(set)
    for edges in fleet.dependencies.values():
        for dst, bounds in edges.items():
            boundaries[dst].update(x for x in bounds if x is not None)
    cuts = {p: sorted(values) for p, values in boundaries.items()}
    # Resolve each outgoing interval to the exact slice of released versions.
    # This includes yanked releases because scans may still contain them.
    classes = {}
    representatives = {}
    candidates = []
    domains = {}
    eligible = {}
    for d, dep in fleet.deployments.items():
        if day % 7 not in dep['windows'] or any(a <= day <= b for a, b in fleet.frozen.get(d, ())):
            continue
        scale = dep['criticality'] * min((w - day) % 7 or 7 for w in dep['windows'])
        domains[d] = {}
        accepted = fleet.accepted(d, day).keys()
        for p, old in fleet.running[d].items():
            if p not in costs:
                costs[p] = {v: sum(risk[i] for i in ids) for v, ids in fleet.coverage[p].items()}
                # Versions in the same interval for every incoming constraint
                # with identical outgoing edges and exposure sets are interchangeable.
                # The newest can be shared everywhere the older one can be used.
                unique = {}
                for v in reversed(fleet.ordered[p]):
                    outgoing = []
                    for q, (lo, hi) in fleet.dependencies.get((p, v), {}).items():
                        values = fleet.ordered.get(q, ())
                        outgoing.append((q, bisect_left(values, lo) if lo is not None else 0,
                                         bisect_left(values, hi) if hi is not None else len(values)))
                    signature = (bisect_right(cuts.get(p, ()), v), frozenset(outgoing),
                                 frozenset(fleet.coverage[p][v]))
                    classes[p, v] = signature
                    if (p, v) not in fleet.yanked:
                        unique.setdefault(signature, v)
                representatives[p] = sorted(unique.values(), key=costs[p].get)
            key = p, old
            if key not in options:
                newer = [v for v in representatives[p] if v > old]
                options[key] = newer
                active = fleet.coverage[p][old]
                fixes[key] = [v for v in newer if not active.issubset(fleet.coverage[p][v])] if active else []
            if options[key]:
                domains[d][p] = options[key]
            targets = fixes[key]
            if accepted and targets:
                active = fleet.coverage[p][old] - accepted
                targets = [v for v in targets if not active.issubset(fleet.coverage[p][v])]
            if targets:
                eligible[d, p] = tuple(targets)
                gain = costs[p][old] - costs[p][targets[0]]
                candidates.append((-gain * scale, d, p))
    candidates.sort()
    chosen, paid = defaultdict(dict), set()
    # Two installed versions can share search results only when their
    # compatibility, exposures and exact newer target lists all agree.
    labels = {}
    identities = {}
    for (p, old), newer in options.items():
        labels[p, old] = identities.setdefault((p, classes[p, old], tuple(newer)), len(identities))
    patterns = {d: tuple(sorted(labels[item] for item in fleet.running[d].items())) for d in domains}
    cache = {}
    graphs = {}
    target_masks = {}
    # If every newer choice requires moving another installed package,
    # its cost is unavoidable. Compute transitive closure before searching
    # individual roots, even for inventories with distinct version domains.
    common = {}
    lower = {}

    def minimum_moves(d, root):
        pattern = patterns[d]
        if pattern not in lower:
            running = fleet.running[d]
            bits = {p: 1 << i for i, p in enumerate(running)}
            moves = bits.copy()
            for p, old in running.items():
                key = p, old
                if key not in common:
                    # An envelope may include gaps. This only weakens the
                    # lower bound, leaving exact tests to the search.
                    bounds = None
                    for v in options[key]:
                        edges = fleet.dependencies.get((p, v), {})
                        if bounds is None:
                            bounds = edges.copy()
                        else:
                            for q in list(bounds):
                                if q not in edges:
                                    del bounds[q]
                                    continue
                                a, b = bounds[q]
                                c, e = edges[q]
                                bounds[q] = (None if a is None or c is None else min(a, c),
                                             None if b is None or e is None else max(b, e))
                        if not bounds:
                            break
                    common[key] = bounds or {}
                for q, interval in common[key].items():
                    if q in running and not holds(interval, running[q]):
                        moves[p] |= bits[q]
            for q, bit in bits.items():
                reach = moves[q]
                for p, mask in moves.items():
                    if mask & bit:
                        moves[p] |= reach
            lower[pattern] = bits, moves
        bits, moves = lower[pattern]
        if root[0] == 'plain':
            return moves[root].bit_count()
        key = pattern, len(paid)
        if key not in credits:
            credits[key] = sum(bit for q, bit in bits.items() if q in purchased
                               and any((q, t) in paid for t in domains[d].get(q, ())))
        return (moves[root] & ~credits[key]).bit_count()

    # A shared purchase covers at most one mandatory package per deployment.
    # Count only the packages for which no target has been bought yet.
    credits = {}
    purchased = set()
    bundles = {}
    left = slots
    # A later purchase may unlock a previously unaffordable shared bundle.
    while True:
        changed = False
        for _, d, p in candidates:
            if p in chosen[d] or (not left and p[0] == 'plain'):
                continue
            installed = fleet.running[d]
            # Requirements stay within one ecosystem. Other purchases cannot
            # affect the feasibility of this extension.
            fixed = {q:v for q,v in chosen[d].items() if q[0] == p[0]}
            available = left + (len(fixed) if p[0] == 'plain' else 0)
            if available < len(installed) and minimum_moves(d, p) > available:
                continue
            key = (patterns[d], tuple(fixed.items()), p, eligible[d, p], min(left, len(installed)),
                   0 if p[0] == 'plain' else len(paid))
            if key not in cache:
                pattern = patterns[d]
                # A previously validated complete bundle can be shared if
                # every assignment is still eligible on this inventory.
                bundle = bundles.get(p)
                if (fleet.stage >= 4 and bundle and not fixed and bundle[p] in eligible[d, p]
                        and bundle.keys() == installed.keys()
                        and all(t in domains[d].get(q, ()) for q, t in bundle.items())):
                    chosen[d].update(bundle)
                    changed = True
                    continue
                if pattern not in graphs:
                    graphs[pattern] = Constraints(fleet.dependencies, installed, domains[d])
                graph = graphs[pattern]
                source = p, installed[p], eligible[d, p]
                if source not in target_masks:
                    valid = set(eligible[d, p])
                    target_masks[source] = sum(1 << i for i, v in enumerate(graph.versions[p])
                                               if v in valid)
                cache[key] = graph.extend(fixed, p, target_masks[source], paid, left)
            result = cache[key]
            if result is None:
                continue
            for q, v in result.items():
                if q not in chosen[d]:
                    if q[0] == 'plain' or (q, v) not in paid:
                        left -= 1
                    if q[0] != 'plain':
                        paid.add((q, v))
                        purchased.add(q)
                        if len(result) == len(installed):
                            bundles[q] = result
            chosen[d].update(result)
            changed = True
        if not changed:
            break
    return [dict(deployment_id=d, ecosystem=p[0], package=p[1], version=fleet.releases[p][v])
            for d in sorted(chosen) for p, v in sorted(chosen[d].items())]
