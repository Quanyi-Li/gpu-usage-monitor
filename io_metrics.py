"""Read-only Linux data-path telemetry. No file tracing or root privileges."""
import os
import math
import pwd
from pathlib import Path
import subprocess
import time


def pressure(text):
    result = {}
    for line in text.splitlines():
        fields = line.split()
        if not fields: continue
        values = {}
        for item in fields[1:]:
            key, value = item.split('=', 1)
            values[key] = int(value) if key=='total' else float(value)
        result[fields[0]] = values
    return result


def filesystem_usage(path, label):
    st = os.statvfs(path)
    total = st.f_blocks * st.f_frsize
    available = st.f_bavail * st.f_frsize
    return dict(label=label, path=str(path), total_bytes=total, available_bytes=available,
                available_pct=100*available/total if total else None,
                inodes_available_pct=100*st.f_favail/st.f_files if st.f_files else None)


def disk_rates(previous, current, seconds):
    if previous is None or seconds <= 0 or any(b < a for i,(a,b) in enumerate(zip(previous, current)) if i != 8):
        return None
    d = [b-a for a, b in zip(previous, current)]
    count = d[0] + d[4]
    return dict(read_mib_s=d[2]*512/1048576/seconds, write_mib_s=d[6]*512/1048576/seconds,
        iops=count/seconds, await_ms=(d[3]+d[7])/count if count else None,
        busy_pct=min(100., d[9]/(seconds*10)), average_queue=d[10]/(seconds*1000),
        in_flight=current[8])


def read_diskstats(text, allowed):
    result = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) >= 14 and p[2] in allowed:
            result[p[2]] = list(map(int, p[3:14]))
    return result


def parse_pcie(text):
    if 'MB/s' not in text:
        return {}
    result = {}
    for line in text.splitlines():
        p = line.split()
        if len(p) != 3 or not p[0].isdigit():
            continue
        def numeric(x):
            try:
                value = float(x)
                return value if math.isfinite(value) else None
            except ValueError:
                return None
        result[int(p[0])] = dict(rx_mb_s=numeric(p[1]), tx_mb_s=numeric(p[2]))
    return result


class Collector:
    def __init__(self, data_dir, interval):
        self.interval = interval
        self.previous = None
        self.users = {}
        self.filesystems = []
        seen = set()
        for path, label in [(Path('/'), '系统盘'), (Path.home(), '用户目录所在盘'), (Path(data_dir), '数据盘')]:
            device = os.stat(path).st_dev
            if device in seen: continue
            seen.add(device); self.filesystems.append((path, label))
        self.devices = {}
        for path in Path('/sys/block').iterdir():
            if path.name.startswith(('loop', 'ram', 'zram')):
                continue
            try:
                rotational = (path / 'queue/rotational').read_text().strip() == '1'
            except OSError:
                rotational = None
            self.devices[path.name] = dict(name=path.name, rotational=rotational)
        dev = os.stat(data_dir).st_dev
        block = Path(f'/sys/dev/block/{os.major(dev)}:{os.minor(dev)}').resolve()
        self.data_device = block.parent.name if (block / 'partition').exists() else block.name

    def raw(self, roots):
        result = dict(time=time.monotonic(), disks={}, cpu=[], mem={}, net={}, vm={}, tasks={}, trees={})
        result['disks'] = read_diskstats(Path('/proc/diskstats').read_text(), self.devices)
        stat_lines = Path('/proc/stat').read_text().splitlines()
        result['cpu'] = list(map(int, stat_lines[0].split()[1:9]))
        result['scheduler'] = {p[0]:int(p[1]) for p in (line.split() for line in stat_lines)
                               if len(p)==2 and p[0] in ('procs_running','procs_blocked')}
        load = Path('/proc/loadavg').read_text().split()
        result['load'] = dict(zip(('one','five','fifteen'), map(float,load[:3])))
        result['cpu_count'] = os.cpu_count()
        result['uptime_seconds'] = float(Path('/proc/uptime').read_text().split()[0])
        result['boot_id'] = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        result['pressure'] = {}
        for resource in ('cpu','memory','io'):
            try: result['pressure'][resource] = pressure(Path('/proc/pressure',resource).read_text())
            except (OSError,ValueError): result['pressure'][resource] = None
        result['filesystems'] = []
        for path,label in self.filesystems:
            try: result['filesystems'].append(filesystem_usage(path,label))
            except OSError as exc: result['filesystems'].append(dict(path=str(path),label=label,error=type(exc).__name__))
        for line in Path('/proc/meminfo').read_text().splitlines():
            p = line.replace(':', '').split()
            if len(p) > 1:
                result['mem'][p[0]] = int(p[1])
        for line in Path('/proc/vmstat').read_text().splitlines():
            p = line.split()
            if p[0] in ('pswpin', 'pswpout', 'oom_kill', 'pgmajfault'):
                result['vm'][p[0]] = int(p[1])
        for line in Path('/proc/net/dev').read_text().splitlines()[2:]:
            name, rest = line.split(':', 1)
            if name.strip() != 'lo':
                p = rest.split()
                result['net'][name.strip()] = (int(p[0]), int(p[8]))
        # Stat contains only process state/parent/start identity, not command args.
        stats = {}
        children = {}
        visible = 0
        for path in Path('/proc').iterdir():
            if not path.name.isdigit():
                continue
            visible += 1
            try:
                text = (path / 'stat').read_text()
                p = text.rsplit(')', 1)[1].split()
                pid = int(path.name)
                uid = path.stat().st_uid
                if uid not in self.users:
                    try: self.users[uid] = pwd.getpwuid(uid).pw_name
                    except KeyError: self.users[uid] = str(uid)
                stats[pid] = dict(pid=pid,username=self.users[uid],command=text.split('(',1)[1].rsplit(')',1)[0],
                    state=p[0], parent=int(p[1]), start=p[19],
                    cpu_ticks=int(p[11])+int(p[12]),rss_mib=int(p[21])*os.sysconf('SC_PAGE_SIZE')/1048576)
                children.setdefault(int(p[1]), []).append(pid)
            except (OSError, ValueError, IndexError):
                pass
        result['proc_stats'] = stats
        result['proc_coverage'] = dict(visible=visible, readable=len(stats))
        blocked = sorted((v for v in stats.values() if v['state']=='D'), key=lambda v:v['pid'])
        result['blocked_total'] = len(blocked)
        result['blocked_processes'] = []
        for item in blocked[:20]:
            item = dict(item)
            try:
                value=Path('/proc',str(item['pid']),'wchan').read_text().strip()
                item['wait_channel'] = value if value!='0' else None
            except OSError: item['wait_channel'] = None
            result['blocked_processes'].append(item)
        result['zombie_count'] = sum(v['state']=='Z' for v in stats.values())
        for root in roots:
            queue, seen = [root], set()
            while queue and len(seen) < 256:
                pid = queue.pop()
                if pid in seen:
                    continue
                seen.add(pid)
                queue.extend(children.get(pid, []))
            members = sorted(pid for pid in seen if pid in stats)
            result['trees'][root] = dict(members=members, truncated=bool(queue),
                blocked=sum(stats[p]['state'] == 'D' for p in members), readable=0)
            for pid in members:
                if pid in result['tasks']:
                    continue
                try:
                    counts = dict(line.split(':', 1) for line in Path(f'/proc/{pid}/io').read_text().splitlines())
                    result['tasks'][pid] = dict(identity=stats[pid]['start'],
                        **{k:int(counts[k]) for k in ['read_bytes', 'write_bytes', 'rchar']})
                except (OSError, ValueError, KeyError):
                    pass
            result['trees'][root]['readable'] = sum(p in result['tasks'] for p in members)
        return result

    def collect(self, processes, gpu_indices):
        errors = []
        try:
            current = self.raw({p['pid'] for p in processes})
        except (OSError, ValueError) as exc:
            return dict(error=type(exc).__name__, disks=[], process_io=[], pcie={})
        previous = self.previous
        dt = current['time'] - previous['time'] if previous else None
        valid = previous is not None and 0 < dt <= self.interval * 1.5
        output = dict(error='', interval_seconds=dt if valid else None, data_device=self.data_device,
                      disks=[], process_io=[], pcie={}, memory={}, network=[], cpu_iowait_pct=None)
        for device, counts in current['disks'].items():
            rate = disk_rates(previous['disks'].get(device), counts, dt) if valid else None
            output['disks'].append(dict(self.devices[device], rates=rate,
                                        data_disk=device == self.data_device))
        if valid:
            delta = [b-a for a, b in zip(previous['cpu'], current['cpu'])]
            total = sum(delta)
            if total > 0 and all(x >= 0 for x in delta):
                output['cpu_iowait_pct'] = 100*delta[4]/total
                output['cpu_busy_pct'] = 100*(total-delta[3]-delta[4])/total
        mem = current['mem']
        for key in ['MemTotal', 'MemAvailable', 'Cached', 'Dirty', 'Writeback', 'SwapTotal', 'SwapFree']:
            output['memory'][key] = mem[key]/1024 if key in mem else None
        for key in ['pswpin', 'pswpout']:
            a = previous['vm'].get(key) if valid else None
            b = current['vm'].get(key)
            output['memory'][key+'_mib_s'] = (b-a)*os.sysconf('SC_PAGE_SIZE')/1048576/dt if a is not None and b is not None and b >= a else None
        output['io_pressure'] = {k:v.get('avg10') for k,v in (current.get('pressure',{}).get('io') or {}).items()}
        output.update(version=2, pressure=current.get('pressure',{}), load=current.get('load'),
            cpu_count=current.get('cpu_count'), scheduler=current.get('scheduler',{}),
            uptime_seconds=current.get('uptime_seconds'), boot_id=current.get('boot_id'),
            filesystems=current.get('filesystems',[]),blocked_processes=current.get('blocked_processes',[]),
            blocked_total=current.get('blocked_total'),zombie_count=current.get('zombie_count'),
            proc_coverage=current.get('proc_coverage',{}))
        same_boot=previous is not None and current.get('boot_id') and current.get('boot_id')==previous.get('boot_id')
        old_vm=previous.get('vm',{}) if same_boot else {}
        oom=current['vm'].get('oom_kill');old_oom=old_vm.get('oom_kill')
        output['oom_kills_delta'] = oom-old_oom if old_oom is not None and oom is not None and oom>=old_oom else None
        output['oom_kills_total'] = oom
        output['oom_observation_seconds'] = dt if old_oom is not None else None
        current_stats=current.get('proc_stats',{});old_stats=previous.get('proc_stats',{}) if valid else {}
        cpu_rates={}
        for pid,item in current_stats.items():
            old=old_stats.get(pid)
            if old and old['start']==item['start'] and item['cpu_ticks']>=old['cpu_ticks']:
                cpu_rates[pid]=100*(item['cpu_ticks']-old['cpu_ticks'])/os.sysconf('SC_CLK_TCK')/dt
        output['top_cpu_processes'] = [dict(current_stats[pid],cpu_percent=rate) for pid,rate in
            sorted(cpu_rates.items(), key=lambda p:-p[1])[:10]]
        for name, values in current['net'].items():
            old = previous['net'].get(name) if valid else None
            rates = [(b-a)/1048576/dt for a,b in zip(old, values)] if old and all(b>=a for a,b in zip(old,values)) else [None,None]
            output['network'].append(dict(interface=name, rx_mib_s=rates[0], tx_mib_s=rates[1]))
        for root, tree in current['trees'].items():
            deltas, matched = dict(read_bytes=0, write_bytes=0, rchar=0), 0
            for pid in tree['members']:
                a = previous['tasks'].get(pid) if valid else None
                b = current['tasks'].get(pid)
                if not a or not b or a['identity'] != b['identity']:
                    continue
                if any(b[k]<a[k] for k in deltas):
                    continue
                matched += 1
                for key in deltas:
                    deltas[key] += b[key]-a[key]
            output['process_io'].append(dict(pid=root, members=len(tree['members']),
                blocked=tree['blocked'], readable=tree['readable'], matched=matched,
                truncated=tree['truncated'],
                cpu_percent=sum(cpu_rates[p] for p in tree['members'] if p in cpu_rates) if any(p in cpu_rates for p in tree['members']) else None,
                cpu_matched=sum(p in cpu_rates for p in tree['members']),
                rss_mib=sum(current_stats[p]['rss_mib'] for p in tree['members'] if p in current_stats) if current_stats else None,
                **{k+'_mib_s':v/1048576/dt if matched else None for k,v in deltas.items()}))
        # PCIe is a brief device-side sample, not a 30-second H2D measurement.
        if gpu_indices:
            try:
                raw = subprocess.check_output(['nvidia-smi', 'dmon', '-i', ','.join(map(str,gpu_indices)),
                    '-s', 't', '-c', '1'], text=True, stderr=subprocess.PIPE, timeout=5)
                output['pcie'] = parse_pcie(raw)
                if not output['pcie']:
                    errors.append('PCIe telemetry unavailable')
            except (OSError, subprocess.SubprocessError):
                errors.append('PCIe telemetry unavailable')
        output['error'] = '; '.join(errors)
        self.previous = current
        return output


def history(rows):
    """Bound API size while retaining averaged disk pressure/throughput history."""
    output = []
    stride = max(1, (len(rows)+299)//300)
    for start in range(0, len(rows), stride):
        chunk = rows[start:start+stride]
        for device in {d['name'] for _, m in chunk for d in m.get('disks', [])}:
            values = [d['rates'] for _,m in chunk for d in m.get('disks', []) if d['name']==device and d['rates']]
            if values:
                output.append(dict(ts=chunk[-1][0], device=device,
                    **{key:sum(v[key] for v in values)/len(values) for key in ['read_mib_s','write_mib_s','busy_pct','average_queue']}))
    return output
