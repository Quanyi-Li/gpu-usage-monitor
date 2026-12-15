"""Conservative, observation-based server incidents; no autonomous remediation."""
from collections import defaultdict

RANK = {'info':1, 'warning':2, 'critical':3}
RULES = [
    'D状态主线程连续观测≥60秒；只读取可见进程，不等于已证明死锁。',
    'I/O PSI some avg60≥10%或full≥5%，持续≥60秒。',
    '机械盘忙碌≥90%且平均排队≥2，持续≥60秒；不只凭忙碌度判满载。',
    'CPU PSI some avg60≥20%且CPU忙碌≥80%，持续≥120秒。',
    '可用内存<10%持续≥120秒；<2%或<1GiB持续≥60秒。',
    '内存PSI some avg60≥1%持续≥120秒；Swap活跃且内存紧张持续≥60秒。',
    '盘可用<5%或<10GiB持续≥60秒；<2%或<1GiB立即提示。inode<5%持续≥60秒。',
    'GPU温度≥80℃持续≥60秒，≥88℃升级严重；显存≥97%持续≥60秒仅提示容量风险。',
    '同一GPU进程集合持续≥10分钟低于5%利用率，仅列待核查，不判定任务挂死。',
    '新观测的内核oom_kill计数增长立即记录；不据此推断具体哪个进程被杀。',
    '监控数据缺口超过1.5个采样周期会截断持续时间，不补算、不当作已恢复。',
]


def psi(io, resource, kind='some'):
    return ((io.get('pressure',{}).get(resource) or {}).get(kind) or {}).get('avg60')


def conditions(sample, gpus, processes, io, known):
    result=[]
    def add(key,category,title,evidence,suggestion,seconds=60,severity='warning',**extra):
        result.append(dict(key=key,category=category,title=title,evidence=evidence,suggestion=suggestion,
            minimum_seconds=seconds,severity=severity,**extra))
    if sample.get('error') or not sample.get('process_ok'):
        add('telemetry','监控','GPU/进程查询不完整',sample.get('error') or '进程列表不可用',
            '先检查采集器和nvidia-smi；未知占用不会标成空闲。',0)
    oom=io.get('oom_kills_delta')
    if oom is not None and oom>0:
        add('oom:'+str(io.get('boot_id'))+':'+str(io.get('oom_kills_total')),'内存','观测到新的OOM kill',
            f"前后{io.get('oom_observation_seconds')}秒观测间隔内核oom_kill计数增加{oom}",
            '核对任务退出码和自己的日志；此计数不能定位被杀进程。',0,'critical')
    for process in io.get('blocked_processes',[]):
        add(f"blocked:{io.get('boot_id')}:{process['pid']}:{process['start']}",'阻塞',
            f"PID {process['pid']} 持续处于D状态",
            f"{process['username']} · {process['command']} · 等待点 {process.get('wait_channel') or '未知/不可读'}",
            '结合设备排队、PSI和该任务日志排查内核等待；D状态不自动等于死锁。',process=process)
    io_some,io_full=psi(io,'io'),psi(io,'io','full')
    if (io_some is not None and io_some>=10) or (io_full is not None and io_full>=5):
        add('io-pressure','I/O','持续I/O阻塞压力',f'PSI avg60 some={io_some}% / full={io_full}%',
            '对照磁盘队列及D状态进程；也可能涉及网络文件系统，不能仅归因于数据盘。')
    for disk in io.get('disks',[]):
        rate=disk.get('rates')
        if not rate:continue
        queued=(disk.get('rotational') and rate['busy_pct']>=90 and rate['average_queue']>=2)
        slow=(rate.get('await_ms') is not None and rate['await_ms']>=50 and rate['average_queue']>=8)
        if queued or slow:
            add('disk:'+disk['name'],'磁盘',disk['name']+' 持续排队/高延迟',
                f"忙碌{rate['busy_pct']:.1f}% · 排队{rate['average_queue']:.2f} · 请求耗时{rate.get('await_ms')}ms",
                '核对同时间段I/O压力和任务阶段；设备吞吐高本身不是异常。')
    cpu_some=psi(io,'cpu');busy=io.get('cpu_busy_pct')
    if cpu_some is not None and busy is not None and cpu_some>=20 and busy>=80:
        add('cpu-pressure','CPU','持续CPU调度竞争',f'CPU忙碌{busy:.1f}% · CPU PSI avg60 {cpu_some:.1f}%',
            '查看CPU进程榜和任务线程数；多核利用率高但无等待时不会触发此规则。',120)
    memory=io.get('memory',{});total=memory.get('MemTotal');available=memory.get('MemAvailable')
    pct=100*available/total if total and available is not None else None
    if pct is not None and (pct<2 or available<1024):
        add('memory-low','内存','可用内存严重不足',f'可用{available/1024:.2f}GiB（{pct:.2f}%）',
            '结合进程RSS和内存PSI检查内存增长；页缓存不等于不可用内存。',60,'critical')
    elif pct is not None and pct<10:
        add('memory-low','内存','可用内存持续偏低',f'可用{available/1024:.2f}GiB（{pct:.2f}%）',
            '检查RSS增长与供数worker数量，不把页缓存当成泄漏。',120)
    mem_some=psi(io,'memory')
    if mem_some is not None and mem_some>=1:
        add('memory-pressure','内存','持续内存回收压力',f'内存PSI some avg60={mem_some:.2f}%',
            '查看可用内存、Swap流量与进程RSS；仍需日志确认是否存在泄漏。',120)
    swap_values=[memory.get(k) for k in ('pswpin_mib_s','pswpout_mib_s')]
    if all(v is not None for v in swap_values):
        swap=sum(swap_values)
        if swap>=10 or (swap>=.5 and pct is not None and pct<20):
            add('swap','内存','持续Swap换入/换出',f'Swap in+out={swap:.2f}MiB/s',
                '这是活跃换页，不是仅有Swap占用；结合内存PSI判断影响。')
    for fs in io.get('filesystems',[]):
        if fs.get('error'):continue
        free=fs['available_bytes']/1024**3;percent=fs['available_pct']
        if percent is not None and (percent<5 or free<10):
            critical=percent<2 or free<1
            add('capacity:'+fs['path'],'容量',fs['label']+' 可用空间不足',
                f"{fs['path']} · 可用{free:.1f}GiB（{percent:.2f}%）",
                '检查自己的输出与checkpoint留存；监控不会自动删除文件。',0 if critical else 60,
                'critical' if critical else 'warning')
        inode=fs.get('inodes_available_pct')
        if inode is not None and inode<5:
            add('inode:'+fs['path'],'容量',fs['label']+' inode紧张',f'剩余inode={inode:.2f}%',
                '小文件数量可能耗尽inode，即使还有磁盘空间。',60,'critical' if inode<1 else 'warning')
    if (io.get('zombie_count') or 0)>=20:
        add('zombies','进程','僵尸进程持续偏多',f"可见进程中Z状态数量={io['zombie_count']}",
            '检查相关父进程的子进程回收；不等同于正在占用GPU。',300)
    by_gpu=defaultdict(list)
    for process in processes:by_gpu[process['uuid']].append(process)
    for gpu in gpus:
        key=gpu['uuid'];temperature=gpu.get('temp')
        if temperature is not None and temperature>=80:
            add('temperature:'+key,'GPU',f"GPU {gpu['idx']} 持续高温",f'GPU温度{temperature:.0f}℃',
                '检查散热与温度趋势；温度阈值是本看板策略，不代表厂商故障判据。',60,
                'critical' if temperature>=88 else 'warning')
        if gpu.get('total') and gpu.get('used') is not None and gpu['used']/gpu['total']>=.97:
            add('vram:'+key,'GPU',f"GPU {gpu['idx']} 显存接近容量",f"{gpu['used']:.0f}/{gpu['total']:.0f}MiB",
                '仅为容量风险，不代表发生了CUDA OOM。',60,'info')
        ps=by_gpu[key]
        if sample.get('process_ok') and ps and (gpu.get('used') or 0)>=256 and gpu.get('util') is not None and gpu['util']<5:
            identity=','.join(sorted(f"{p['pid']}:{p.get('identity','')}" for p in ps))
            add('gpu-low:'+key+':'+identity,'待核查',f"GPU {gpu['idx']} 长期有进程但低负载",
                f"利用率{gpu['util']:.0f}% · PID "+','.join(str(p['pid']) for p in ps),
                '可能是服务待命、CPU阶段、等待输入或阻塞；需要任务日志，不能判定挂死。',600,'info')
    if 'GPU query failed' not in sample.get('error',''):
        present={g['uuid'] for g in gpus}
        for key,gpu in known.items():
            if key not in present:
                add('missing:'+key,'GPU',f"GPU {gpu['idx']} 从可见设备列表消失",key,
                    '核对nvidia-smi与管理员维护情况；查询失败与设备消失分开记录。')
    if io.get('sample_seconds',0)>sample['interval']*.8:
        add('collector-slow','监控','采集耗时持续偏长',f"采集耗时{io['sample_seconds']:.2f}秒",
            '检查监控自身及系统响应；采样空缺不会被当作正常区间。')
    return result


def summarize(samples,gpu_rows,process_rows,io_rows,now,cutoff):
    gs=defaultdict(list);ps=defaultdict(list)
    for row in gpu_rows:gs[row['sample_id']].append(row)
    for row in process_rows:ps[row['sample_id']].append(row)
    ios=dict(io_rows);live={};closed=[];timeline=[];known={};previous=None;available_since=None
    def close(key,status):
        item=live.pop(key)
        if item['qualified']:
            if key.startswith('oom:') and status=='resolved':status='recorded'
            item=dict(item,status=status,ended_at=item['last_seen'])
            closed.append(item)
    latest_io={}
    for sample in samples:
        ts=sample['ts'];io=ios.get(ts,{})
        usable=io.get('version',0)>=2
        gap=previous is not None and (ts-previous['ts']>1.5*max(sample['interval'],previous['interval']) or
            (io.get('boot_id') and previous.get('boot_id') and io['boot_id']!=previous['boot_id']))
        if gap or not usable:
            for key in list(live):close(key,'observation_gap')
        if not usable:
            timeline.append(dict(ts=ts,level=None));previous=dict(sample,boot_id=None);continue
        if available_since is None:available_since=ts
        current_gpus=gs[sample['id']]
        for gpu in current_gpus:known[gpu['uuid']]=gpu
        observed=conditions(sample,current_gpus,ps[sample['id']],io,known)
        keys={c['key'] for c in observed}
        for key in list(live):
            if key not in keys:
                missing=False
                if key.startswith(('temperature:','vram:','gpu-low:','missing:')):
                    missing='GPU query failed' in sample.get('error','') or (key.startswith('gpu-low:') and not sample.get('process_ok'))
                    device=next((g for g in current_gpus if g['uuid']==key.split(':',1)[1].split(':',1)[0]),None)
                    required=('temp',) if key.startswith('temperature:') else ('used','total') if key.startswith('vram:') else ('used','util')
                    if not key.startswith('missing:') and (device is None or any(device.get(k) is None for k in required)):missing=True
                if key.startswith('disk:'):
                    missing=not any(d['name']==key.split(':',1)[1] and d.get('rates') for d in io.get('disks',[]))
                if key.startswith(('capacity:','inode:')):
                    missing=not any(fs['path']==key.split(':',1)[1] and not fs.get('error') for fs in io.get('filesystems',[]))
                if key.startswith('blocked:'):
                    c=io.get('proc_coverage',{});missing=c.get('readable',0)<c.get('visible',0)
                if key=='cpu-pressure':missing=psi(io,'cpu') is None or io.get('cpu_busy_pct') is None
                if key=='io-pressure':missing=psi(io,'io') is None and psi(io,'io','full') is None
                if key=='memory-pressure':missing=psi(io,'memory') is None
                if key=='memory-low':missing=io.get('memory',{}).get('MemAvailable') is None
                if key=='swap':missing=any(io.get('memory',{}).get(k) is None for k in ('pswpin_mib_s','pswpout_mib_s'))
                close(key,'observation_gap' if missing else 'resolved')
        for condition in observed:
            key=condition['key']
            if key not in live:live[key]=dict(condition,started_at=ts,last_seen=ts,qualified=False,observations=0)
            item=live[key]
            peak=item.get('peak_severity',item['severity'])
            item.update(condition,last_seen=ts,observations=item['observations']+1)
            item['peak_severity']=max((peak,condition['severity']),key=lambda s:RANK[s])
            item['observed_seconds']=ts-item['started_at']
            item['qualified']=item['qualified'] or item['observed_seconds']>=condition['minimum_seconds']
        level=max((RANK[x['severity']] for x in live.values() if x['qualified']),default=0)
        total=io.get('memory',{}).get('MemTotal');available=io.get('memory',{}).get('MemAvailable')
        timeline.append(dict(ts=ts,level=level,cpu_busy_pct=io.get('cpu_busy_pct'),io_psi=psi(io,'io'),
            memory_available_pct=100*available/total if total and available is not None else None,
            blocked=io.get('blocked_total')))
        latest_io=io;previous=dict(sample,boot_id=io.get('boot_id'))
    latest=samples[-1] if samples else None
    fresh=bool(latest and now-latest['ts']<=1.5*latest['interval'])
    current_usable=bool(latest and ios.get(latest['ts'],{}).get('version',0)>=2)
    active=[dict(v,status='active') for v in live.values() if v['qualified']] if fresh and current_usable else []
    active.sort(key=lambda v:(-RANK[v['severity']],v['started_at']))
    pending=[dict(v,status='pending') for v in live.values() if not v['qualified']] if fresh and current_usable else []
    events=[e for e in closed if e['last_seen']>=cutoff]+active
    events.sort(key=lambda e:e['last_seen'],reverse=True)
    blocked=[]
    if current_usable:
        for p in latest_io.get('blocked_processes',[]):
            key=f"blocked:{latest_io.get('boot_id')}:{p['pid']}:{p['start']}"
            blocked.append(dict(p,observed_seconds=live.get(key,{}).get('observed_seconds',0)))
    state='unknown'
    if fresh and current_usable:
        state=active[0]['severity'] if active else ('warming' if latest_io.get('interval_seconds') is None else 'ok')
    stride=max(1,(len(timeline)+299)//300);reduced=[]
    for i in range(0,len(timeline),stride):
        chunk=timeline[i:i+stride];out=dict(ts=chunk[-1]['ts'])
        for field in ('cpu_busy_pct','io_psi','memory_available_pct','blocked'):
            values=[x[field] for x in chunk if x.get(field) is not None]
            out[field]=sum(values)/len(values) if values else None
        levels=[x['level'] for x in chunk if x['level'] is not None]
        out['level']=max(levels) if levels else None;reduced.append(out)
    coverage=[]
    if not current_usable:coverage.append('尚无新版主机指标；旧GPU历史不补造异常记录。')
    else:
        for resource in ('cpu','memory','io'):
            if not latest_io.get('pressure',{}).get(resource):coverage.append(resource+' PSI不可读')
        for fs in latest_io.get('filesystems',[]):
            if fs.get('error'):coverage.append(fs['label']+'容量不可读')
        if not latest_io.get('filesystems'):coverage.append('文件系统容量不可见')
        c=latest_io.get('proc_coverage',{})
        if c.get('readable',0)<c.get('visible',0):coverage.append('部分进程统计不可读或在采样时退出')
        missing_gpu=[g['idx'] for g in gs[latest['id']] if any(g.get(k) is None for k in ('temp','used','total','util'))]
        if missing_gpu:coverage.append('GPU '+','.join(map(str,missing_gpu))+' 部分传感器不可读')
        if state=='ok' and (not latest_io.get('filesystems') or any(not latest_io.get('pressure',{}).get(k) for k in ('cpu','memory','io'))):
            state='limited'
        if state=='ok' and missing_gpu:state='limited'
    return dict(state=state,fresh=fresh,available_since=available_since,active=active,pending=pending[:12],
        events=events[:40],blocked_processes=blocked,history=reduced,coverage=coverage,rules=RULES,
        scope='外部可观测异常线索；不检测任务语义进度，不自动停止进程，不读取完整参数/环境/工作文件')
