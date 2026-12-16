"""HTTP adapter and crash-safe journal. A committed event precedes every acknowledgement."""
import base64
import hashlib
import json
import os
import re
import sqlite3
import socketserver
import threading
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from model import Error, Fleet, ID, fields, found, require, validate

ROUTES = {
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


def read(fleet, path, query, target, team):
    if target is not None:
        if path.startswith('/deployments/'):
            return {'deployment': fleet.deployments[target]}
        return {'advisory': fleet.advisories[target]}
    if path == '/summary':
        return fleet.totals()
    q = parse_qs(query, keep_blank_values=True)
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
    return fleet.exposures(team, only, after, int(limit))


def missing_target(fleet, op, target):
    if target is None:
        return False
    return target not in (fleet.advisories if op == 'exploited' else fleet.deployments)


def execute(fleet, event, op, target, restoring=False):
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
        result = fleet.apply(op, target, body)
        fleet.day = body['day']
        fleet.summary = None
    except Error as error:
        result = error.result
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


def restore(rows):
    fleet = None
    for raw in rows:
        event = decode(raw)
        if fleet is None:
            fleet = Fleet(event)
        else:
            caller, key, path, body, *saved = event
            require(tuple(caller) in fleet.tokens and type(key) is str and 1 <= len(key) <= 200)
            op, target = route('POST', path, caller, fleet)
            validate(op, body)
            require(execute(fleet, event, op, target, restoring=True)[1])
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
        self.rows = [row[0] for row in self.db.execute('SELECT data FROM events ORDER BY seq')]
        self.fleet = restore(self.rows)
        self.blocks = []
        self.pending = []
        for raw in self.rows:
            self.cache(raw)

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
        self.replace(rows, fleet)

    def replace(self, rows, fleet):
        with self.db:
            self.db.execute('DELETE FROM events')
            self.db.executemany('INSERT INTO events(data) VALUES (?)', ((raw,) for raw in rows))
        self.rows, self.fleet = rows, fleet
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
            validate(op, body)
        except (Error, UnicodeError):
            found(not missing_target(fleet, op, target))
            raise
        event = [caller, key, path, body]
        result, fresh = execute(fleet, event, op, target)
        if fresh:
            data = encode(event)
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

    def log_message(self, *args):
        pass

    def handle_request(self):
        try:
            length = int(self.headers.get('Content-Length', 0))
            require(length >= 0)
            raw = self.rfile.read(length)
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
