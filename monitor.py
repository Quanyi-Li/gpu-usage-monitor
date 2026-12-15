#!/usr/bin/env python3
"""Read-only NVIDIA usage accounting and loopback-only live dashboard (stdlib)."""
import argparse
import csv
import fcntl
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import math
import os
from pathlib import Path
import signal
import socket
import sqlite3
import subprocess
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS samples(id INTEGER PRIMARY KEY,ts REAL NOT NULL,interval REAL NOT NULL,
    process_ok INTEGER NOT NULL,error TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS samples_ts ON samples(ts);
CREATE TABLE IF NOT EXISTS gpu(sample_id INTEGER REFERENCES samples(id) ON DELETE CASCADE,
    uuid TEXT,idx INTEGER,name TEXT,total REAL,used REAL,util REAL,mem_util REAL,temp REAL,power REAL,
    PRIMARY KEY(sample_id,uuid));
CREATE TABLE IF NOT EXISTS process(sample_id INTEGER REFERENCES samples(id) ON DELETE CASCADE,
    uuid TEXT,pid INTEGER,username TEXT,command TEXT,used REAL,age REAL,identity TEXT,
    PRIMARY KEY(sample_id,uuid,pid));
CREATE TABLE IF NOT EXISTS host_io(sample_id INTEGER PRIMARY KEY REFERENCES samples(id) ON DELETE CASCADE,
    payload TEXT NOT NULL);
"""


def number(value):
    try:
        n = float(value)
        return n if math.isfinite(n) else None
    except (ValueError, TypeError):
        return None


def command(args):
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE, timeout=12)


def rows(text):
    return list(csv.reader(io.StringIO(text), skipinitialspace=True))


def process_details(pids):
    """No full command line, environment, open files, or other users' file contents."""
    if not pids:
        return {}
    try:
        output = command(['ps', '-p', ','.join(map(str, sorted(pids))),
                          '-o', 'pid=,user=,etimes=,comm='])
    except subprocess.CalledProcessError as exc:
        output = exc.output or ''  # Some/all processes may have exited meanwhile.
    result = {}
    try:
        boot_id = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    except OSError:
        boot_id = ''
    for line in output.splitlines():
        parts = line.split(None, 3)
        if len(parts) != 4:
            continue
        pid, username, age, executable = parts
        # Kernel process start ticks distinguish PID reuse when procfs permits.
        identity = ''
        try:
            stat = Path('/proc', pid, 'stat').read_text().rsplit(')', 1)[1].split()
            identity = boot_id + ':' + stat[19]
        except (OSError, IndexError):
            pass
        result[int(pid)] = (username, executable, number(age), identity)
    return result


def snapshot(interval):
    started = time.time()
    gpus, processes, errors = [], [], []
    fields = 'index,uuid,name,memory.total,memory.used,utilization.gpu,utilization.memory,temperature.gpu,power.draw'
    try:
        for row in rows(command(['nvidia-smi', '--query-gpu=' + fields,
                                 '--format=csv,noheader,nounits'])):
            if len(row) != 9:
                raise ValueError('Unexpected GPU CSV row')
            idx, uuid, name, *values = row
            gpus.append(dict(idx=int(idx), uuid=uuid.strip(), name=name.strip(),
                             **dict(zip(['total', 'used', 'util', 'mem_util', 'temp', 'power'], map(number, values)))))
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        errors.append('GPU query failed: ' + type(exc).__name__)
    process_ok = False
    try:
        raw = rows(command(['nvidia-smi', '--query-compute-apps=gpu_uuid,pid,process_name,used_memory',
                            '--format=csv,noheader,nounits']))
        raw = [r for r in raw if r and not r[0].startswith('No running')]
        if any(len(r) != 4 for r in raw):
            raise ValueError('Unexpected process CSV row')
        details = process_details({int(r[1]) for r in raw})
        for uuid, pid, executable, used in raw:
            owner, comm, age, identity = details.get(int(pid), ('unknown', Path(executable).name, None, ''))
            program = Path(executable).name
            label = program + ' (' + comm + ')' if comm != program else program
            processes.append(dict(uuid=uuid.strip(), pid=int(pid), username=owner, command=label,
                                  used=number(used), age=age, identity=identity))
        process_ok = True
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        errors.append('Process/owner query failed: ' + type(exc).__name__)
    return dict(ts=started, interval=interval, process_ok=process_ok,
                error='; '.join(errors), gpus=gpus, processes=processes)


def connect(path, readonly=False):
    db = sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True, timeout=10) if readonly else sqlite3.connect(path, timeout=10)
    db.row_factory = sqlite3.Row
    db.execute('PRAGMA foreign_keys=ON')
    return db


def initialize(path):
    with connect(path) as db:
        db.executescript(SCHEMA)
        host = socket.gethostname()
        previous = db.execute("SELECT value FROM meta WHERE key='host'").fetchone()
        if previous and previous[0] != host:
            raise RuntimeError('Database belongs to a different host')
        db.execute("INSERT OR REPLACE INTO meta VALUES('host',?)", (host,))


def save(path, sample, purge_before=None):
    with connect(path) as db:
        cur = db.execute('INSERT INTO samples(ts,interval,process_ok,error) VALUES(?,?,?,?)',
                         (sample['ts'], sample['interval'], sample['process_ok'], sample['error']))
        sid = cur.lastrowid
        for g in sample['gpus']:
            db.execute('INSERT INTO gpu VALUES(?,?,?,?,?,?,?,?,?,?)',
                       (sid, *(g[k] for k in ['uuid', 'idx', 'name', 'total', 'used', 'util', 'mem_util', 'temp', 'power'])))
        for p in sample['processes']:
            db.execute('INSERT INTO process VALUES(?,?,?,?,?,?,?,?)',
                       (sid, *(p[k] for k in ['uuid', 'pid', 'username', 'command', 'used', 'age', 'identity'])))
        if 'io' in sample:
            db.execute('INSERT INTO host_io VALUES(?,?)', (sid, json.dumps(sample['io'], allow_nan=False)))
        if purge_before is not None:
            db.execute('DELETE FROM samples WHERE ts<?', (purge_before,))


def summarize(samples, gpu_rows, process_rows, now, hours, low_threshold=5, low_minutes=30):
    """Time-weighted observed allocation; missing samples never fill a long outage."""
    cutoff = now - hours * 3600
    by_sample = {}
    for p in process_rows:
        by_sample.setdefault((p['sample_id'], p['uuid']), []).append(p)
    groups = {}
    for g in gpu_rows:
        groups.setdefault(g['sample_id'], []).append(g)
    users, devices, shared_events = {}, {}, []
    latest = samples[-1] if samples else None
    for i, s in enumerate(samples):
        following = samples[i + 1]['ts'] if i + 1 < len(samples) else now
        # Cap each observation's support to 1.5 nominal intervals. Clamp to window.
        end = min(following, now, s['ts'] + 1.5 * s['interval'])
        weight = max(0, end - max(s['ts'], cutoff))
        for g in groups.get(s['id'], []):
            key = g['uuid']
            d = devices.setdefault(key, dict(uuid=key, idx=g['idx'], name=g['name'],
                 observed_seconds=0., util_seconds=0., util_integral=0., occupied_seconds=0.,
                 low_seconds=0., shared_seconds=0., timeline=[], last_owners=None,
                 low_since=None, low_last=None, low_max=0.))
            ps = by_sample.get((s['id'], key), [])
            owners = sorted({p['username'] for p in ps if p['username'] != 'unknown'})
            occupied = s['process_ok'] and bool(ps)
            low = bool(occupied and g['used'] is not None and g['used'] >= 256
                       and g['util'] is not None and g['util'] < low_threshold)
            d['observed_seconds'] += weight
            if g['util'] is not None:
                d['util_seconds'] += weight
                d['util_integral'] += weight * g['util']
            if occupied:
                d['occupied_seconds'] += weight
            if len(owners) > 1:
                d['shared_seconds'] += weight
                if owners != d['last_owners']:
                    shared_events.append(dict(ts=s['ts'], gpu=g['idx'], users=owners))
            d['last_owners'] = owners if s['process_ok'] else None
            if low:
                if d['low_last'] is None or s['ts'] - d['low_last'] > 1.5 * s['interval']:
                    d['low_since'] = max(s['ts'], cutoff)
                d['low_last'] = s['ts']
                d['low_seconds'] += weight
                d['low_max'] = max(d['low_max'], end - d['low_since'])
            else:
                d['low_since'] = d['low_last'] = None
            d['timeline'].append(dict(ts=s['ts'], util=g['util'], used=g['used'], known=bool(s['process_ok'])))
            if s['process_ok']:
                # Unique (user,GPU) per sample: multiple PIDs do not inflate GPU-hours.
                for username in {p['username'] for p in ps}:
                    u = users.setdefault(username, dict(username=username, gpu_seconds=0.,
                        shared_seconds=0., memory_gib_seconds=0., memory_known_seconds=0., pids=set()))
                    owned = [p for p in ps if p['username'] == username]
                    u['gpu_seconds'] += weight
                    if len(owners) > 1:
                        u['shared_seconds'] += weight
                    if all(p['used'] is not None for p in owned):
                        u['memory_gib_seconds'] += weight * sum(p['used'] for p in owned) / 1024
                        u['memory_known_seconds'] += weight
                    u['pids'].update((p['pid'], p.get('identity', '')) for p in owned)
    latest_id = latest['id'] if latest else None
    for d in devices.values():
        current = next((g for g in groups.get(latest_id, []) if g['uuid'] == d['uuid']), None)
        d['current'] = current
        d['processes'] = by_sample.get((latest_id, d['uuid']), [])
        d['average_util'] = d['util_integral'] / d['util_seconds'] if d['util_seconds'] else None
        # No current alert if latest sample failed/stale or the GPU disappeared.
        fresh = latest and now - latest['ts'] <= latest['interval'] * 1.5
        low_duration = max(0., now - d['low_since']) if d['low_since'] is not None and fresh and current else 0.
        d['low_current_seconds'] = low_duration
        d['low_alert'] = low_duration >= low_minutes * 60
        # At most ~300 historical points/GPU; average within bins, preserve gaps.
        series = d['timeline']
        stride = max(1, math.ceil(len(series) / 300))
        reduced = []
        for j in range(0, len(series), stride):
            chunk = series[j:j+stride]
            values = [x['util'] for x in chunk if x['util'] is not None]
            reduced.append(dict(ts=chunk[-1]['ts'], util=sum(values)/len(values) if values else None))
        d['timeline'] = reduced
        d.pop('last_owners', None)
    for u in users.values():
        u['process_count'] = len(u.pop('pids'))
    return dict(generated_at=now, window_hours=hours, first_sample=samples[0]['ts'] if samples else None,
        latest=latest, gpus=sorted(devices.values(), key=lambda x:x['idx']),
        users=sorted(users.values(), key=lambda x:-x['gpu_seconds']),
        shared_events=shared_events[-40:][::-1], low_threshold=low_threshold, low_minutes=low_minutes)


def read_summary(path, hours, threshold, low_minutes):
    now = time.time()
    with connect(path, readonly=True) as db:
        # One transaction prevents cross-table races with collection/purge.
        db.execute('BEGIN')
        start = now - hours * 3600 - 600
        ss = [dict(r) for r in db.execute('SELECT * FROM samples WHERE ts>=? ORDER BY ts,id', (start,))]
        gs = [dict(r) for r in db.execute('SELECT g.* FROM gpu g JOIN samples s ON s.id=g.sample_id WHERE s.ts>=? ORDER BY s.ts,s.id', (start,))]
        ps = [dict(r) for r in db.execute('SELECT p.* FROM process p JOIN samples s ON s.id=p.sample_id WHERE s.ts>=?', (start,))]
        host = db.execute("SELECT value FROM meta WHERE key='host'").fetchone()[0]
        ios = [(r['ts'], json.loads(r['payload'])) for r in db.execute(
            'SELECT s.id,s.ts,h.payload FROM host_io h JOIN samples s ON s.id=h.sample_id WHERE s.ts>=? ORDER BY s.ts,s.id', (start,))]
    result = summarize(ss, gs, ps, now, hours, threshold, low_minutes)
    result['host'] = host
    from io_metrics import history
    result['io'] = dict(latest=ios[-1][1] if ios and ss and ios[-1][0] == ss[-1]['ts'] else None,
                        history=history(ios))
    from health import summarize as server_health
    result['health'] = server_health(ss,gs,ps,ios,now,now-hours*3600)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--data-dir', type=Path, required=True)
    parser.add_argument('--interval', type=float, default=30)
    parser.add_argument('--retain-days', type=int, default=7)
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--low-threshold', type=float, default=5)
    parser.add_argument('--low-minutes', type=float, default=30)
    parser.add_argument('--once', action='store_true', help='Collect one sample without starting HTTP')
    args = parser.parse_args()
    if args.interval < 10 or not 1 <= args.retain_days <= 90:
        parser.error('interval >=10 seconds; retention 1..90 days')
    directory = args.data_dir.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    os.umask(0o077)
    lock = (directory / 'collector.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        parser.exit(1, 'Collector already running in this directory\n')
    logger = logging.getLogger('gpu-monitor')
    logger.setLevel(logging.INFO)
    handler = RotatingFileHandler(directory / 'monitor.log', maxBytes=2_000_000, backupCount=2)
    handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    logger.addHandler(handler)
    database = directory / 'usage.sqlite3'
    initialize(database)
    from io_metrics import Collector
    io_collector = Collector(directory, args.interval)
    stop = threading.Event()
    state = {'last_error': None}
    def collect():
        last_purge = 0
        while not stop.is_set():
            began = time.monotonic()
            try:
                s = snapshot(args.interval)
                try:
                    s['io'] = io_collector.collect(s['processes'], [g['idx'] for g in s['gpus']])
                except Exception as exc:
                    logger.exception('I/O telemetry failed; GPU data retained')
                    s['io'] = dict(error=type(exc).__name__, disks=[], process_io=[], pcie={})
                s['io']['sample_seconds'] = time.monotonic()-began
                purge = time.time() - args.retain_days * 86400 if began - last_purge >= 3600 else None
                save(database, s, purge)
                if purge is not None:
                    last_purge = began
                state['last_error'] = s['error'] or ('主机指标采集失败：'+s['io'].get('error','unknown') if s['io'].get('version',0)<2 else None)
                if s['error']:
                    logger.warning(s['error'])
            except Exception:
                state['last_error'] = 'Collector error; see monitor.log'
                logger.exception('Collection failed')
            if args.once:
                return
            stop.wait(max(0.1, args.interval - (time.monotonic() - began)))
    if args.once:
        collect()
        print(json.dumps(read_summary(database, 24, args.low_threshold, args.low_minutes), ensure_ascii=False))
        return
    cache, cache_lock = {}, threading.Lock()
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_GET(self):
            parsed = urlparse(self.path)
            try:
                if parsed.path == '/':
                    body = Path(__file__).with_name('dashboard.html').read_bytes()
                    kind = 'text/html; charset=utf-8'
                elif parsed.path in ['/api/summary', '/api/summary.csv']:
                    hours = float(parse_qs(parsed.query).get('hours', ['24'])[0])
                    if not math.isfinite(hours) or not 1 <= hours <= args.retain_days * 24:
                        raise ValueError('Invalid hours')
                    with cache_lock:
                        entry = cache.get(hours)
                        if not entry or time.monotonic() - entry[0] >= 10:
                            value = read_summary(database, hours, args.low_threshold, args.low_minutes)
                            value.update(retain_days=args.retain_days, collector_error=state['last_error'])
                            if len(cache) >= 8:
                                cache.clear()
                            cache[hours] = (time.monotonic(), value)
                        value = cache[hours][1]
                    if parsed.path.endswith('.csv'):
                        stream = io.StringIO()
                        writer = csv.writer(stream)
                        writer.writerow(['user', 'observed_GPU_hours', 'shared_GPU_hours', 'allocated_GiB_hours'])
                        for u in value['users']:
                            # Neutralize spreadsheet formula prefixes in user-controlled names.
                            name = u['username']
                            if name.startswith(('=', '+', '-', '@')):
                                name = "'" + name
                            writer.writerow([name, u['gpu_seconds']/3600, u['shared_seconds']/3600, u['memory_gib_seconds']/3600])
                        body, kind = stream.getvalue().encode('utf-8-sig'), 'text/csv; charset=utf-8'
                    else:
                        body, kind = json.dumps(value, ensure_ascii=False, allow_nan=False).encode(), 'application/json; charset=utf-8'
                else:
                    self.send_error(404)
                    return
                self.send_response(200)
                self.send_header('Content-Type', kind)
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Cache-Control', 'no-store')
                self.send_header('X-Content-Type-Options', 'nosniff')
                self.end_headers()
                self.wfile.write(body)
            except (ValueError, OverflowError):
                self.send_error(400)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except Exception:
                logger.exception('Report failed')
                self.send_error(503)
    # Bind before starting collection: a port conflict must not leave an orphan.
    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    worker = threading.Thread(target=collect, daemon=True)
    worker.start()
    runtime = dict(pid=os.getpid(), host=socket.gethostname(), started=time.time(),
                   port=server.server_address[1], interval=args.interval, retain_days=args.retain_days,
                   database=str(database), bind='127.0.0.1')
    (directory / 'runtime.json').write_text(json.dumps(runtime, indent=2))
    def finish(signum, frame):
        stop.set()
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, finish)
    signal.signal(signal.SIGINT, finish)
    logger.info('Started %s', runtime)
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.server_close()
        worker.join(timeout=40)
        logger.info('Stopped')


if __name__ == '__main__':
    main()
