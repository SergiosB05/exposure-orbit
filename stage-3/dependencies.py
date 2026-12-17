"""Installed dependency graphs and simultaneous patch selection."""
from collections import defaultdict
from bisect import bisect_right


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


def extend(deps, installed, fixed, root, targets, options, paid, budget):
    # A broken edge touching a chosen version forces the other endpoint
    # to move. Branch only on such endpoints and never change a fixed choice.
    selected = fixed.copy()

    def search(p, versions, remaining):
        for v in versions:
            cost = int(p[0] == 'plain' or (p, v) not in paid)
            if cost > remaining:
                continue
            selected[p] = v
            needed = set()
            valid = True
            for src, old in installed.items():
                for dst, bounds in deps.get((src, selected.get(src, old)), {}).items():
                    if src not in selected and dst not in selected:
                        continue
                    if holds(bounds, selected.get(dst, installed.get(dst))):
                        continue
                    other = dst if src in selected else src
                    if other in selected or other not in options:
                        valid = False
                        break
                    needed.add(other)
                if not valid:
                    break
            if valid:
                if not needed:
                    return selected
                left = remaining - cost
                if sum(q[0] == 'plain' or not any((q, t) in paid for t in options[q])
                       for q in needed) <= left:
                    q = min(needed, key=lambda x: (len(options[x]), x))
                    if search(q, options[q], left):
                        return selected
            del selected[p]
        return None

    return search(root, targets, budget)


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
    representatives = {}
    candidates = []
    domains = {}
    for d, dep in fleet.deployments.items():
        if day % 7 not in dep['windows'] or any(a <= day <= b for a, b in fleet.frozen.get(d, ())):
            continue
        scale = dep['criticality'] * min((w - day) % 7 or 7 for w in dep['windows'])
        domains[d] = {}
        for p, old in fleet.running[d].items():
            if p not in costs:
                costs[p] = {v: sum(risk[i] for i in ids) for v, ids in fleet.coverage[p].items()}
                # Versions in the same interval for every incoming constraint
                # with identical outgoing edges and exposure sets are interchangeable.
                # The newest can be shared everywhere the older one can be used.
                unique = {}
                for v in reversed(fleet.ordered[p]):
                    if (p, v) not in fleet.yanked:
                        signature = (bisect_right(cuts.get(p, ()), v),
                                     frozenset(fleet.dependencies.get((p, v), {}).items()),
                                     frozenset(fleet.coverage[p][v]))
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
            if fixes[key]:
                gain = costs[p][old] - costs[p][fixes[key][0]]
                candidates.append((-gain * scale, d, p))
    candidates.sort()
    chosen, paid = defaultdict(dict), set()
    patterns = {d: tuple(sorted(fleet.running[d].items())) for d in domains}
    cache = {}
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
            key = (patterns[d], tuple(fixed.items()), p, min(left, len(installed)),
                   0 if p[0] == 'plain' else len(paid))
            if key not in cache:
                cache[key] = extend(fleet.dependencies, installed, fixed, p, fixes[p, installed[p]],
                                    domains[d], paid, left)
            result = cache[key]
            if result is None:
                continue
            for q, v in result.items():
                if q not in chosen[d]:
                    if q[0] == 'plain' or (q, v) not in paid:
                        left -= 1
                    if q[0] != 'plain':
                        paid.add((q, v))
            chosen[d].update(result)
            changed = True
        if not changed:
            break
    return [dict(deployment_id=d, ecosystem=p[0], package=p[1], version=fleet.releases[p][v])
            for d in sorted(chosen) for p, v in sorted(chosen[d].items())]
