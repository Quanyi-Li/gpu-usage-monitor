from copy import deepcopy
import json
import os
from pathlib import Path
import tempfile
import shutil
import subprocess
import time
import unittest
from unittest.mock import patch

import health
import io_metrics
import monitor


def host():
    return dict(version=2,interval_seconds=30,boot_id='boot',cpu_busy_pct=95,cpu_count=16,
        pressure={k:dict(some=dict(avg60=0),full=dict(avg60=0)) for k in ('cpu','io','memory')},
        memory=dict(MemTotal=256000,MemAvailable=128000,Cached=200000,SwapTotal=10000,SwapFree=9000,
                    pswpin_mib_s=0,pswpout_mib_s=0),
        filesystems=[dict(path='/',label='system',available_bytes=100*1024**3,total_bytes=1024**4,
                        available_pct=10,inodes_available_pct=50)],
        disks=[],blocked_total=0,blocked_processes=[],proc_coverage=dict(visible=1,readable=1),
        zombie_count=0,oom_kills_delta=0)


def blocked(pid=12,start='100'):
    return dict(pid=pid,start=start,state='D',username='user',command='python',wait_channel=None)


def evaluate(values,times=None,now=None,gpu_values=None,errors=None):
    times=times or [100+30*i for i in range(len(values))]
    ss=[dict(id=i+1,ts=t,interval=30,process_ok=True,error=(errors or {}).get(i,'')) for i,t in enumerate(times)]
    gs=[dict(sample_id=i+1,uuid='gpu0',idx=0,temp=60,total=24000,used=1000,util=99) for i in range(len(values))]
    # Merge overrides separately to allow N/A sensor fixtures.
    for i,g in enumerate(gs):g.update((gpu_values or {}).get(i,{}))
    return health.summarize(ss,gs,[],list(zip(times,values)),now if now is not None else times[-1]+1,0)


class HealthTests(unittest.TestCase):
    def test_high_gpu_cpu_cache_and_unused_swap_not_automatically_bad(self):
        result=evaluate([host(),host(),host()])
        self.assertEqual(result['state'],'ok');self.assertEqual(result['active'],[])

    def test_transient_and_persistent_blocked_process(self):
        d=host();d['blocked_processes']=[blocked()];d['blocked_total']=1
        self.assertFalse(evaluate([d,host()])['events'])
        result=evaluate([d,d,d]);self.assertEqual(result['active'][0]['observed_seconds'],60)
        self.assertEqual(result['blocked_processes'][0]['pid'],12)

    def test_pid_reuse_does_not_accumulate_duration(self):
        a=host();a['blocked_processes']=[blocked()]
        b=host();b['blocked_processes']=[blocked(start='200')]
        result=evaluate([a,a,b,b]);self.assertFalse(result['active'])
        self.assertEqual(result['pending'][0]['observed_seconds'],30)

    def test_gap_ends_observation_without_claiming_recovery(self):
        d=host();d['blocked_processes']=[blocked()]
        result=evaluate([d,d,d,d],times=[100,130,160,300])
        self.assertEqual(result['events'][0]['status'],'observation_gap')
        self.assertFalse(result['active'])

    def test_stale_and_legacy_samples_never_claim_current_ok(self):
        self.assertEqual(evaluate([host()],now=200)['state'],'unknown')
        self.assertEqual(evaluate([dict(disks=[])])['state'],'unknown')
        self.assertFalse(evaluate([host()],now=200)['active'])

    def test_new_oom_is_recorded_without_attributing_pid(self):
        d=host();d.update(oom_kills_delta=2,oom_kills_total=10,oom_observation_seconds=30)
        result=evaluate([d]);self.assertEqual(result['state'],'critical')
        self.assertNotIn('process',result['active'][0])
        result=evaluate([d,host()]);self.assertEqual(result['events'][0]['status'],'recorded')

    def test_disk_queue_requires_duration_and_not_busy_alone(self):
        d=host();d['disks']=[dict(name='sdb',rotational=True,rates=dict(busy_pct=100,average_queue=.2,await_ms=5))]
        self.assertFalse(evaluate([d,d,d])['active'])
        d['disks'][0]['rates']['average_queue']=3
        self.assertEqual(evaluate([d,d,d])['active'][0]['category'],'磁盘')

    def test_gpu_query_failure_does_not_claim_temperature_recovered(self):
        ss=[dict(id=i+1,ts=100+i*30,interval=30,process_ok=True,error='') for i in range(4)]
        gs=[dict(sample_id=i+1,uuid='gpu',idx=0,temp=90,total=24000,used=1000,util=99) for i in range(3)]
        ss[-1]['error']='GPU query failed: TimeoutExpired'
        r=health.summarize(ss,gs,[],[(s['ts'],host()) for s in ss],191,0)
        temperature=[e for e in r['events'] if e['key'].startswith('temperature:')][0]
        self.assertEqual(temperature['status'],'observation_gap')

    def test_filesystem_capacity_and_inodes(self):
        d=host();d['filesystems'][0].update(available_pct=1,available_bytes=1024**3)
        self.assertEqual(evaluate([d])['state'],'critical')
        d=host();d['filesystems'][0]['inodes_available_pct']=2
        self.assertEqual(evaluate([d,d,d])['active'][0]['category'],'容量')

    def test_pressure_visibility_and_missing_gpu_memory(self):
        d=host();d['pressure']['io']=None
        result=evaluate([d]);self.assertEqual(result['state'],'limited')
        result=evaluate([host()],gpu_values={0:dict(used=None)})
        self.assertEqual(result['state'],'limited')

    def test_sql_read_summary_keeps_legacy_and_adds_health(self):
        with tempfile.TemporaryDirectory() as directory:
            db=Path(directory)/'test.db';monitor.initialize(db)
            for i in range(3):
                g=dict(uuid='gpu',idx=0,name='test',total=24000,used=1000,util=99,mem_util=0,temp=50,power=20)
                monitor.save(db,dict(ts=100+30*i,interval=30,process_ok=True,error='',gpus=[g],processes=[],io=host()))
            with patch('monitor.time.time',return_value=161):result=monitor.read_summary(db,1,5,30)
            self.assertEqual(result['health']['state'],'ok');self.assertEqual(len(result['gpus']),1)
            json.dumps(result,allow_nan=False)

    def test_pressure_parser_keeps_integer_total(self):
        d=io_metrics.pressure('some avg10=1.00 avg60=2.00 avg300=3.00 total=12345678901234567')
        self.assertIsInstance(d['some']['total'],int);self.assertEqual(d['some']['avg60'],2)

    def test_process_cpu_counter_identity_and_oom_across_gap(self):
        c=io_metrics.Collector.__new__(io_metrics.Collector)
        c.interval=30;c.data_device='sdb';c.devices={}
        old=dict(time=0,boot_id='same',disks={},cpu=[1]*8,mem={},vm=dict(oom_kill=4),net={},tasks={},
            proc_stats={1:dict(start='birth',cpu_ticks=10,rss_mib=100)},trees={1:dict(members=[1],blocked=0,readable=0,truncated=False)})
        new=deepcopy(old);new['time']=30
        new['proc_stats'][1]['cpu_ticks']+=30*os.sysconf('SC_CLK_TCK')
        c.previous=old
        with patch.object(c,'raw',return_value=new):r=c.collect([dict(pid=1)],[])
        self.assertEqual(r['process_io'][0]['cpu_percent'],100)
        new=deepcopy(new);new['time']=100;new['vm']['oom_kill']=6
        c.previous=old
        with patch.object(c,'raw',return_value=new):r=c.collect([dict(pid=1)],[])
        self.assertIsNone(r['interval_seconds']);self.assertEqual(r['oom_kills_delta'],2)
        new['boot_id']='reboot';c.previous=old
        with patch.object(c,'raw',return_value=new):r=c.collect([dict(pid=1)],[])
        self.assertIsNone(r['oom_kills_delta'])

    @unittest.skipUnless(shutil.which('node'),'Node unavailable; backend tests still run')
    def test_dashboard_renders_normal_blocked_oom_legacy_stale_and_partial(self):
        now=time.time()
        base=dict(host='test',latest=dict(ts=now,interval=30,process_ok=True,error=''),window_hours=1,
            retain_days=7,low_minutes=30,low_threshold=5,users=[],shared_events=[],
            gpus=[dict(idx=0,uuid='gpu0',name='test',current=dict(used=1000,total=24000,util=90,temp=60,power=200),
                processes=[],timeline=[],average_util=90,observed_seconds=60,occupied_seconds=60,low_alert=False)],
            io=dict(latest=host(),history=[]))
        cases=[]
        def add(name,d,expected):cases.append(dict(name=name,data=d,expected=expected))
        d=deepcopy(base);d['health']=evaluate([host()]*3,times=[now-60,now-30,now]);add('normal',d,'未观测到持续异常')
        h=host();h['blocked_processes']=[blocked()]
        d=deepcopy(base);d['health']=evaluate([h]*3,times=[now-60,now-30,now]);add('blocked',d,'持续异常')
        h=host();h.update(oom_kills_delta=1,oom_kills_total=3)
        d=deepcopy(base);d['health']=evaluate([h],times=[now]);add('oom',d,'严重')
        d=deepcopy(base);d['io']['latest']={};add('legacy',d,'未知')
        d=deepcopy(base);d['latest']['ts']=now-1000;add('stale',d,'未知')
        h=host();h['pressure']['io']=None
        d=deepcopy(base);d['health']=evaluate([h],times=[now]);add('partial',d,'部分指标')
        with tempfile.TemporaryDirectory() as directory:
            path=Path(directory)/'cases.json';path.write_text(json.dumps(cases))
            subprocess.run(['node',str(Path(__file__).with_name('test_dashboard.js')),str(path)],check=True,capture_output=True,text=True)


if __name__=='__main__':unittest.main()
