"""HTTP adapter and crash-safe journal. A committed event precedes every acknowledgement."""
import base64
import gc
import hashlib
import json
import os
import re
import sqlite3
import socketserver
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

from collections import defaultdict
from model import implicit_pair, pair, Error, Fleet, ID, fields, found, require, validate

from versions import ECOSYSTEMS

ROUTES = {
    ('POST', '/acceptances'): 'team ops',
    ('POST', '/advisories/*/amendments'): 'feed',
    ('POST', '/advisories/*/withdrawal'): 'feed',
    ('POST', '/yanks'): 'feed',
    ('POST', '/freezes'): 'team ops',
    ('POST', '/tokens'): 'ops',
    ('POST', '/releases'): 'feed',
    ('POST', '/advisories'): 'feed',
    ('POST', '/advisories/*/exploited'): 'feed',
    ('POST', '/deployments/*/scans'): 'scanner',
    ('POST', '/deployments/*/changes'): 'ops',
    ('POST', '/plans'): 'ops',
    ('GET', '/deployments/*'): 'ops team',
    ('GET', '/advisories/*'): 'ops',
    ('GET', '/exposures'): 'ops team',
    ('GET', '/summary'): 'ops',
}


def encode(obj):
    return json.dumps(obj, separators=(',', ':'), ensure_ascii=True).encode()


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs))
    return obj


def decode(raw):
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)
    except (ValueError, RecursionError):
        raise Error(422, 'validation_failed')


def route(method, path, caller, fleet):
    parts = path.split('/')
    target = None
    if len(parts) >= 3 and parts[1] in ('deployments', 'advisories'):
        target, parts[2] = parts[2], '*'
    allowed = ROUTES.get((method, '/'.join(parts)))
    found(allowed)
    require(caller[0] in allowed.split(), 403, 'forbidden')
    if target is not None and method == 'GET':
        if parts[1] == 'deployments':
            fleet.deployment(target, caller[1])
        else:
            found(target in fleet.advisories)
    return parts[-1], target


def as_of(fleet, q):
    if 'as_of' not in q:
        return fleet.day
    values = q['as_of']
    require(len(values) == 1 and re.fullmatch('[0-9]+', values[0]))
    day = int(values[0])
    require(fleet.floor <= day <= fleet.day)
    return day


def view(fleet, q):
    day = as_of(fleet, q)
    known = None
    if 'known' in q:
        values = q['known']
        require('as_of' in q and len(values) == 1 and re.fullmatch('[0-9]+', values[0]))
        known = int(values[0])
        require(max(day, fleet.origin) <= known <= fleet.day)
    return fleet.at(day, known)


def read(fleet, path, query, target, team):
    q = parse_qs(query, keep_blank_values=True)
    if target is not None:
        require('known' not in q)
        if path.startswith('/deployments/'):
            return {'deployment': fleet.record_at(target, as_of(fleet, q))}
        return {'advisory': fleet.advisories[target]}
    if path == '/summary':
        return view(fleet, q).totals()
    only = q['deployment_id'][0] if 'deployment_id' in q else None
    if only is not None:
        fleet.deployment(only, team)
    require(all(len(v) == 1 for v in q.values()))
    limit = q.get('limit', ['100'])[0]
    require(re.fullmatch('[0-9]+', limit) and 1 <= int(limit) <= 500)
    after = ('', '')
    if 'after' in q:
        after = tuple(q['after'][0].split('/'))
        require(len(after) == 2 and all(ID.fullmatch(x) for x in after))
    ecosystem = q.get('ecosystem', [None])[0]
    require(ecosystem is None or ecosystem in ECOSYSTEMS)
    return view(fleet, q).exposures(team, only, after, int(limit), ecosystem)


def missing_target(fleet, op, target):
    if target is None:
        return False
    return target not in (fleet.advisories if op in ('exploited', 'amendments', 'withdrawal') else fleet.deployments)


def legacy_response(obj):
    if isinstance(obj, dict):
        return {k: legacy_response(v) for k, v in obj.items() if k != 'ecosystem'}
    if isinstance(obj, list):
        return [legacy_response(v) for v in obj]
    return obj


def execute(fleet, event, op, target, restoring=False, legacy=False, stage=4):
    fleet.stage = stage
    caller, key, path, body, *saved = event
    identity = (tuple(caller), key)
    previous = fleet.responses.get(identity)
    missing = missing_target(fleet, op, target)
    if previous:
        found(not missing)
        require(previous[:2] == (path, body), 409, 'idempotency_key_reuse')
        return previous[2], False
    try:
        found(not missing)
        result = fleet.apply(op, target, body, caller[1])
        fleet.day = max(fleet.day, body['day'])
        fleet.summary = None
    except Error as error:
        result = error.result
    if stage == 3:
        fleet.origin = fleet.day
    if stage < 4 and result[0] < 300 and 'advisory' in result[1]:
        result = result[0], {'advisory': {k: v for k, v in result[1]['advisory'].items()
                                         if k not in ('amended_day', 'withdrawn_day')}}
    if stage == 2:
        fleet.floor = fleet.day
    if stage < 3 and op == 'releases' and result[0] == 201:
        result[1]['release'].pop('requires')
    if legacy and result[0] < 300:
        if 'deployment' in result[1]:
            dep = result[1]['deployment']
            packages = [implicit_pair(x['package'], x['version']) for x in dep['packages']]
            result = result[0], {'deployment': dict(dep, packages=packages)}
        else:
            result = result[0], legacy_response(result[1])
    if op == 'plans' and result[0] == 201:
        upgrades = result[1]['plan']['upgrades']
        if restoring:
            require(saved == [upgrades])
        else:
            event.append(upgrades)
    else:
        require(not saved)
    fleet.responses[identity] = path, body, result
    return result, True


# Capture the whole JSON string, including escaped quotes and backslashes.
# Validate the key length after decoding, just as on the general replay path.
SCAN_ROW = re.compile(
    rb'(\{"v[234]":)?\[\["scanner",null\],("(?:[^"\\]|\\.)*"),'
    rb'"(/deployments/[A-Za-z0-9._:-]{1,64}/scans)",\{'
    rb'(?:"day":(0|[1-9][0-9]*),"packages":(\[.*\])|'
    rb'"packages":(\[.*\]),"day":(0|[1-9][0-9]*))\}\](\})?')


class Inventory(list):
    """Keep ordered request items for exact retries and parsed versions for replay."""


def parse_inventory(data, legacy, cache):
    if data == b'[]':
        return []
    require(data.startswith(b'[{') and data.endswith(b'}]'))
    entries = []
    items = Inventory()
    for token in data[2:-2].split(b'},{'):
        cached = cache.get(token)
        if cached is None:
            item = decode(b'{' + token + b'}')
            validate('scans', dict(day=0, packages=[item]), legacy)
            entry = pair(item.get('ecosystem', 'plain'), item['package'], item['version'])
            if len(cache) >= 32768:
                cache.clear()
            cached = cache[token] = item, entry
        item, entry = cached
        items.append(item)
        entries.append(entry)
    items.running = {p: v for p, v, _ in entries}
    require(len(items.running) == len(entries))
    items.entries = entries
    return items


def restore(rows):
    if len(rows) < 3000 or not gc.isenabled():
        return replay(rows)
    # Large restores run at startup or under the journal lock. Avoid
    # repeatedly tracing retained retry records while building the index.
    gc.disable()
    try:
        return replay(rows)
    finally:
        gc.collect()
        gc.enable()


def replay(rows):
    fleet = None
    stage = 1
    inventories = {}
    items = {True: {}, False: {}}
    for raw in rows:
        match = SCAN_ROW.fullmatch(raw) if fleet is not None else None
        if match:
            marker, encoded_key, path, day, data, packages_first, day_last, end = match.groups()
            current = int(marker[3:4]) if marker else 1
            require(bool(marker) == bool(end) and current >= stage)
            stage = current
            key = decode(encoded_key)
            require(1 <= len(key) <= 200)
            if day is None:
                data, day = packages_first, day_last
            legacy = not marker
            cache_key = legacy, data
            packages = inventories.get(cache_key)
            if packages is None:
                packages = parse_inventory(data, legacy, items[legacy])
                if len(inventories) >= 2048:
                    inventories.clear()
                inventories[cache_key] = packages
            event = [('scanner', None), key, path.decode(), dict(day=int(day), packages=packages)]
            target = event[2].split('/')[2]
            require(execute(fleet, event, 'scans', target, restoring=True, legacy=legacy, stage=stage)[1])
            continue
        event = decode(raw)
        if fleet is not None and type(event) is dict:
            tag = 'v4' if 'v4' in event else 'v3' if 'v3' in event else 'v2'
            fields(event, tag)
            require(int(tag[1]) >= stage)
            stage = int(tag[1])
            event = event[tag]
        elif fleet is not None:
            require(stage == 1)
        legacy = stage == 1
        if fleet is None:
            fleet = Fleet(event)
            fleet.replay_history = fleet.scans
        else:
            caller, key, path, body, *saved = event
            require(tuple(caller) in fleet.tokens and type(key) is str and 1 <= len(key) <= 200)
            op, target = route('POST', path, caller, fleet)
            require(not legacy or op not in ('freezes', 'yanks'))
            require(stage >= 3 or op != 'releases' or 'requires' not in body)
            require(stage >= 4 or (op not in ('amendments', 'withdrawal', 'acceptances')
                                   and (op != 'exploited' or 'since' not in body)))
            validate(op, body, legacy, fleet.advisories.get(target))
            require(execute(fleet, event, op, target, restoring=True, legacy=legacy, stage=stage)[1])
    if fleet is not None:
        fleet.finish_replay()
    return fleet


class Journal:
    BLOCK_SIZE = 128

    # Each row is a reset or a first completed request. Replay derives immutable
    # responses. Accepted plans retain their exact historical upgrade choices.
    def __init__(self):
        self.db = sqlite3.connect(os.getenv('EXPOSURE_DB', 'fleet.db'), check_same_thread=False)
        self.db.execute('PRAGMA journal_mode=WAL')
        self.db.execute('PRAGMA synchronous=FULL')
        self.db.execute('CREATE TABLE IF NOT EXISTS events(seq INTEGER PRIMARY KEY, data BLOB)')
        self.rows, self.blocks, self.pending = [], [], []
        for raw, in self.db.execute('SELECT data FROM events ORDER BY seq'):
            if raw.startswith(b'!'):
                block = raw[1:]
                batch = zlib.decompress(base64.b64decode(block)).split(b'\n')
                self.rows.extend(batch)
                if len(batch) == self.BLOCK_SIZE:
                    self.blocks.append(block.decode())
                else:
                    self.pending.extend(batch)
            else:
                self.rows.append(raw)
                self.cache(raw)
        self.fleet = restore(self.rows)

    def cache(self, raw):
        self.pending.append(raw)
        if len(self.pending) == self.BLOCK_SIZE:
            self.blocks.append(self.pack(self.pending))
            self.pending = []

    @staticmethod
    def pack(rows):
        return base64.b64encode(zlib.compress(b'\n'.join(rows), 1)).decode()

    def export(self):
        blocks = self.blocks + ([self.pack(self.pending)] if self.pending else [])
        return {'events': blocks, 'sha256': hashlib.sha256(encode(blocks)).hexdigest()}

    def load(self, doc):
        try:
            fields(doc, 'events sha256')
            blocks = doc['events']
            require(type(blocks) is list and hashlib.sha256(encode(blocks)).hexdigest() == doc['sha256'])
            rows = []
            for index, block in enumerate(blocks):
                compressed = base64.b64decode(block, validate=True)
                require(base64.b64encode(compressed).decode() == block)
                stream = zlib.decompressobj()
                data = stream.decompress(compressed)
                # The one-shot decoder silently ignores bytes after the first stream.
                require(stream.eof and not stream.unused_data and not stream.unconsumed_tail)
                batch = data.split(b'\n')
                require(all(batch) and len(batch) <= self.BLOCK_SIZE)
                require(len(batch) == self.BLOCK_SIZE or index == len(blocks) - 1)
                rows.extend(batch)
            fleet = restore(rows)
        except Exception:
            raise Error(422, 'validation_failed')
        self.replace(rows, fleet, blocks)

    def replace(self, rows, fleet, blocks=None):
        with self.db:
            self.db.execute('DELETE FROM events')
            # Persist the exact validated compressed import in one transaction.
            # Ordinary appends remain single uncompressed journal records.
            records = rows if blocks is None else (b'!' + block.encode() for block in blocks)
            self.db.executemany('INSERT INTO events(data) VALUES (?)', ((raw,) for raw in records))
        self.rows, self.fleet = rows, fleet
        if blocks is not None:
            full, tail = divmod(len(rows), self.BLOCK_SIZE)
            self.blocks = blocks[:full]
            self.pending = rows[-tail:] if tail else []
            return
        self.blocks, self.pending = [], []
        for raw in rows:
            self.cache(raw)

    def request(self, method, url, headers, raw):
        parsed = urlsplit(url)
        path = unquote(parsed.path)
        if method == 'GET' and path == '/health':
            return 200, {'status': 'ok'}
        if method == 'GET' and path == '/_test/export':
            return 200, self.export()
        if method == 'POST' and path in ('/_test/reset', '/_test/import'):
            doc = decode(raw)
            if path == '/_test/reset':
                self.replace([encode(doc)], Fleet(doc))
            else:
                self.load(doc)
            return 204, None
        fleet = self.fleet
        scheme, _, token = headers.get('Authorization', '').partition(' ')
        caller = fleet and scheme.lower() == 'bearer' and fleet.callers.get(token)
        require(caller, 401, 'unauthenticated')
        op, target = route(method, path, caller, fleet)
        if method == 'GET':
            return 200, read(fleet, path, parsed.query, target, caller[1])
        key = headers.get('Idempotency-Key', '')
        try:
            require(1 <= len(key) <= 200 and len(headers.get_all('Idempotency-Key')) == 1)
            body = decode(raw)
            validate(op, body, advisory=fleet.advisories.get(target))
        except (Error, UnicodeError):
            found(not missing_target(fleet, op, target))
            raise
        if op == 'scans':
            body = dict(day=body['day'], packages=body['packages'])
        event = [caller, key, path, body]
        result, fresh = execute(fleet, event, op, target)
        if fresh:
            data = encode({'v4': event})
            try:
                with self.db:
                    self.db.execute('INSERT INTO events(data) VALUES (?)', (data,))
            except sqlite3.Error:
                # Do not expose a transition whose commit is uncertain.
                os._exit(1)
            self.rows.append(data)
            self.cache(data)
        return result


class Server(ThreadingHTTPServer):
    request_queue_size = 128

    def server_bind(self):
        # HTTPServer normally performs a reverse DNS lookup during startup.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]


class Handler(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def handle(self):
        try:
            super().handle()
        except ConnectionResetError:
            # Browsers may close an idle keep-alive socket on navigation.
            pass

    def log_message(self, *args):
        pass

    def handle_request(self):
        try:
            length = int(self.headers.get('Content-Length', 0))
            require(length >= 0)
            raw = self.rfile.read(length)
            if self.command == 'GET' and urlsplit(self.path).path == '/dashboard':
                data = Path(__file__).with_name('dashboard.html').read_bytes()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                return
            with lock:
                status, payload = journal.request(self.command, self.path, self.headers, raw)
        except Error as error:
            status, payload = error.result
        except (ValueError, OverflowError, UnicodeError):
            status, payload = Error(422, 'validation_failed').result
        data = b'' if status == 204 else encode(payload)
        self.send_response(status)
        if status != 204:
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    do_GET = do_POST = handle_request


if __name__ == '__main__':
    port = int(os.getenv('PORT', '8080'))
    print(f'Opening Exposure journal for port {port}', flush=True)
    lock = threading.Lock()
    journal = Journal()
    with Server(('0.0.0.0', port), Handler) as server:
        print(f'Exposure listening on 0.0.0.0:{server.server_port}', flush=True)
        server.serve_forever()
