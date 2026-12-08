"""Single-job USB extension. No shell dispatch and no automatic network probes."""
import concurrent.futures
import json
import sys
import threading
import time
import zlib

from infrastructure import analyze, compact_note, compact_page
from intelligence import Intelligence
from net_tools import Health, dns_explore, endpoint, exercise, tcp_check
from wire import Link

RESULT_LIMIT = 2688


def safe_field(value, limit):
    value = ''.join(c if ord(c) >= 32 and ord(c) != 127 else ' ' for c in str(value))
    raw = value.encode('utf-8')
    return raw if len(raw) <= limit else raw[:limit-3].decode('utf-8', 'ignore').encode() + b'...'


def result_frames(ident, rows):
    prefix = f'T\t{ident}\t'.encode()
    payload = b''
    count = 0
    capped = False
    for key, value in rows:
        record = safe_field(key, 40) + b'\t' + safe_field(value, 412) + b'\n'
        if len(payload) + len(record) > RESULT_LIMIT - 32:
            capped = True
            continue
        payload += record
        count += 1
        yield prefix + str(count - 1).encode() + b'\t' + record
    if capped:
        record = b'limit\tUART result limit\n'
        yield prefix + str(count).encode() + b'\t' + record
        payload += record
        count += 1
    yield prefix + f'E\t{count}\t{zlib.crc32(payload)}\n'.encode()


def page(snapshot, cursor):
    if not snapshot:
        return [('error', 'no-snapshot')]
    facts = snapshot['facts'] + snapshot.get('health', [])
    if not 0 <= cursor < max(1, len(facts)):
        return [('error', 'cursor')]
    rows = [('snapshot', snapshot['time']), ('total', str(len(facts)))]
    for i, record in enumerate(facts[cursor:cursor + 5], cursor):
        value = json.dumps(record, ensure_ascii=False, separators=(',', ':'))
        if len(value.encode()) > 410:
            record = {**record, 'detail': safe_field(record['detail'], 68).decode()}
            value = json.dumps(record, ensure_ascii=False, separators=(',', ':'))
        if len(value.encode()) <= 412:
            rows.append(('fact', value))
        else:
            rows.append(('limit', f'Record {i + 1} exceeds page line limit'))
    rows.append(('next', str(cursor + 5) if cursor + 5 < len(facts) else ''))
    return rows


class Tools:
    def __init__(self, allow_tcp=None, allow_dns=False, clock=time.monotonic):
        self.allow_tcp = allow_tcp
        self.allow_dns = allow_dns
        self.clock = clock
        self.last = {}

    def prepare(self, task, snapshots):
        """Validate and reserve the rate limit before dispatching to a worker."""
        op, *args = task
        if op == 'tcp' and len(args) == 2:
            try:
                target = endpoint(*args)
            except ValueError:
                return lambda _: [('error', 'invalid-target')]
            if target != self.allow_tcp:
                return lambda _: [('error', 'tcp-not-authorized')]
            action = lambda stop: tcp_check(*target, stop)
        elif op == 'dns' and len(args) == 1 and self.allow_dns:
            action = lambda stop: dns_explore(args[0], stop)
        elif op == 'dns':
            return lambda _: [('error', 'dns-not-authorized')]
        elif op == 'lab' and len(args) == 1 and args[0] in ('http', 'dns', 'tcp'):
            action = lambda stop: exercise(args[0], stop)
        elif op in ('page', 'analysis') and len(args) == 2 and args[1].isascii() and args[1].isdecimal() and len(args[1]) <= 6:
            snapshot = snapshots.get(args[0])
            if op == 'analysis':
                return lambda _: compact_page(snapshot['infrastructure'], int(args[1])) if snapshot else [('error', 'no-snapshot')]
            return lambda _: page(snapshot, int(args[1]))
        else:
            return lambda _: [('error', 'invalid-task')]
        now = self.clock()
        limit = {'tcp': 30, 'dns': 15, 'lab': 2}[op]
        if op in self.last and now - self.last[op] < limit:
            return lambda _: [('error', 'rate-limit')]
        self.last[op] = now
        return action


def run_job(action, stop):
    try:
        return action(stop)
    except InterruptedError:
        return [('error', 'cancelled')]
    except ValueError:
        return [('error', 'invalid-input-or-response')]
    except OSError:
        return [('error', 'local-io')]


def serve(args, collect, shutdown=None):
    tools = Tools(tuple(args.allow_tcp) if args.allow_tcp else None, args.allow_dns)
    health, intelligence = Health(), Intelligence()
    snapshots = {}
    link, worker, stop, running = None, None, None, None
    get_at = 0
    pending = None
    support = True

    def snapshot():
        data = collect()
        data['health'] = health.sample(data['time'])
        data['infrastructure'] = analyze(data, getattr(args, 'inventory', ()))
        data['notes'] = intelligence.update(data)
        data['notes'].insert(0, compact_note(data['infrastructure']))
        return data

    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
        try:
            while shutdown is None or not shutdown.is_set():
                now = time.monotonic()
                if pending is None and now >= get_at:
                    pending = pool.submit(snapshot)
                try:
                    if link is None:
                        link = Link(args.uart, args.baud)
                        link.handshake()
                        support = True
                    if pending and pending.done():
                        data = pending.result()
                        pending = None
                        link.publish(data)
                        snapshots[data['time']] = data
                        while len(snapshots) > 3:
                            snapshots.pop(next(iter(snapshots)))
                        get_at = now + args.interval
                        print(f'{data["time"]} UART ACK', flush=True)
                    if support:
                        deadline = time.monotonic() + 1.2
                        link.send(b'P\t1\n', deadline)
                        reply = link.receive(deadline).decode('utf-8').split('\t')
                        while reply[0] == 'Q':
                            reply = link.receive(deadline).decode('utf-8').split('\t')
                        if reply[0] == 'ERR':
                            support = False
                            print('UART v1: firmware has no tools extension', file=sys.stderr, flush=True)
                        elif reply[:2] == ['J', 'start'] and len(reply) >= 5 and reply[2].isdecimal():
                            if worker and not worker.done():
                                stop.set()
                                # No second concurrent job, including after an aborted resolver.
                                for frame in result_frames(int(reply[2]), [('error', 'previous-job-cancelling')]):
                                    link.send(frame, deadline)
                                link.receive(deadline)
                            else:
                                running = int(reply[2])
                                stop = threading.Event()
                                worker = pool.submit(run_job, tools.prepare(reply[3:], snapshots), stop)
                        elif reply[:2] == ['J', 'keep'] and len(reply) == 3 and reply[2] == str(running):
                            if worker and worker.done():
                                for frame in result_frames(running, worker.result()):
                                    link.send(frame, deadline)
                                link.receive(deadline)
                                worker, running = None, None
                        elif reply == ['J', 'idle'] and worker:
                            stop.set()
                            if worker.done():
                                worker, running = None, None
                    time.sleep(.28)
                except (OSError, ValueError, UnicodeError) as error:
                    if stop:
                        stop.set()
                    if link is not None:
                        link.close()
                        link = None
                    print(f'UART Offline: {error}', file=sys.stderr, flush=True)
                    time.sleep(2)
        except KeyboardInterrupt:
            return 130
        finally:
            if stop:
                stop.set()
            if link:
                link.close()
