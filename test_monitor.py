"""Accounting tests: double counting and sampling gaps can misrepresent users."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import monitor
import io_metrics


def sample(sid, ts, ok=True):
    return dict(id=sid, ts=ts, interval=30, process_ok=ok, error='')


def gpu(sid, util=0):
    return dict(sample_id=sid, uuid='GPU-test', idx=0, name='test', total=24000,
                used=1000, util=util, mem_util=0, temp=40, power=30)


def proc(sid, pid=1, user='a'):
    return dict(sample_id=sid, uuid='GPU-test', pid=pid, username=user,
                command='python', used=500, age=100, identity=str(pid))


class Accounting(unittest.TestCase):
    def test_disk_units_and_queue_is_a_gauge(self):
        a = [10,0,100,50,20,0,200,100,8,100,200]
        b = [20,0,200,90,30,0,300,160,2,200,600]
        r = io_metrics.disk_rates(a,b,10)
        self.assertAlmostEqual(r['read_mib_s'],100*512/1048576/10)
        self.assertEqual(r['await_ms'],5)
        self.assertEqual(r['busy_pct'],1)
        self.assertEqual(r['average_queue'],.04)
        self.assertEqual(r['in_flight'],2)
        self.assertIsNone(io_metrics.disk_rates(b,a,10))

    def test_pcie_units_missing_values(self):
        self.assertEqual(io_metrics.parse_pcie('# Idx MB/s MB/s\n0 12 -\n6 0 0')[0],
                         dict(rx_mb_s=12.,tx_mb_s=None))
        self.assertEqual(io_metrics.parse_pcie('# Idx KB/s KB/s\n0 12 15'),{})

    def test_io_table_migration_preserves_gpu_records(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'test.sqlite3'
            monitor.initialize(path)
            g=gpu(1);g.pop('sample_id')
            monitor.save(path,dict(ts=100,interval=30,process_ok=True,error='',gpus=[g],processes=[]))
            monitor.initialize(path)
            monitor.save(path,dict(ts=130,interval=30,process_ok=True,error='',gpus=[g],processes=[],io={'disks':[]}))
            with monitor.connect(path) as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM gpu').fetchone()[0],2)
                self.assertEqual(db.execute('SELECT COUNT(*) FROM host_io').fetchone()[0],1)
            monitor.save(path,dict(ts=160,interval=30,process_ok=True,error='',gpus=[],processes=[]),purge_before=150)
            with monitor.connect(path) as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM host_io').fetchone()[0],0)

    def test_process_io_reuse_and_missing_permission_do_not_count_lifetime(self):
        c=io_metrics.Collector.__new__(io_metrics.Collector)
        c.interval=30;c.data_device='sdb';c.devices={}
        raw=dict(time=30,disks={},cpu=[1]*8,mem={},vm={},net={},
                 tasks={1:dict(identity='new',read_bytes=9999,write_bytes=0,rchar=10000)},
                 trees={1:dict(members=[1,2],readable=1,blocked=1,truncated=False)})
        c.previous=dict(raw,time=0,tasks={1:dict(identity='old',read_bytes=0,write_bytes=0,rchar=0)})
        with patch.object(c,'raw',return_value=raw):
            result=c.collect([{'pid':1}],[])
        self.assertIsNone(result['process_io'][0]['read_bytes_mib_s'])
        self.assertEqual(result['process_io'][0]['readable'],1)
        self.assertEqual(result['process_io'][0]['members'],2)

    def test_two_processes_on_one_gpu_count_one_gpu_time(self):
        d = monitor.summarize([sample(1, 100)], [gpu(1)], [proc(1), proc(1, 2)], 130, 1)
        self.assertEqual(d['users'][0]['gpu_seconds'], 30)
        self.assertAlmostEqual(d['users'][0]['memory_gib_seconds'], 1000/1024*30)

    def test_sharing_counts_each_user_and_physical_gpu_once(self):
        d = monitor.summarize([sample(1, 100)], [gpu(1)], [proc(1), proc(1, 2, 'b')], 130, 1)
        self.assertEqual([u['gpu_seconds'] for u in d['users']], [30, 30])
        self.assertEqual(d['gpus'][0]['occupied_seconds'], 30)
        self.assertEqual(d['gpus'][0]['shared_seconds'], 30)
        self.assertEqual(len(d['shared_events']), 1)

    def test_outage_is_not_filled_or_reported_as_continuous_idle(self):
        ss = [sample(1, 100), sample(2, 130), sample(3, 700)]
        d = monitor.summarize(ss, [gpu(i) for i in [1, 2, 3]],
                              [proc(i) for i in [1, 2, 3]], 730, 1, low_minutes=2)
        self.assertEqual(d['users'][0]['gpu_seconds'], 105)
        self.assertEqual(d['gpus'][0]['low_current_seconds'], 30)
        self.assertFalse(d['gpus'][0]['low_alert'])

    def test_failed_process_query_is_not_counted_as_free_or_occupied(self):
        d = monitor.summarize([sample(1, 100, False)], [gpu(1)], [], 130, 1)
        self.assertFalse(d['latest']['process_ok'])
        self.assertEqual(d['gpus'][0]['occupied_seconds'], 0)
        self.assertFalse(d['users'])

    def test_unknown_util_not_zero_and_stale_sample_does_not_alert(self):
        d = monitor.summarize([sample(1, 100)], [gpu(1, None)], [proc(1)], 5000, 2)
        self.assertIsNone(d['gpus'][0]['average_util'])
        self.assertFalse(d['gpus'][0]['low_alert'])
        self.assertEqual(d['users'][0]['gpu_seconds'], 45)

    def test_real_sql_roundtrip_and_retention(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'test.sqlite3'
            monitor.initialize(path)
            for ts in [100, 130]:
                g, p = gpu(1), proc(1)
                g.pop('sample_id'); p.pop('sample_id')
                monitor.save(path, dict(ts=ts, interval=30, process_ok=True,
                              error='', gpus=[g], processes=[p]), purge_before=120)
            with monitor.connect(path) as db:
                self.assertEqual(db.execute('SELECT COUNT(*) FROM samples').fetchone()[0], 1)
                self.assertEqual(db.execute('SELECT COUNT(*) FROM gpu').fetchone()[0], 1)
                self.assertEqual(db.execute('SELECT COUNT(*) FROM process').fetchone()[0], 1)

    def test_failed_nvml_query_retains_unknown_status(self):
        good = '0, GPU-test, Demo GPU, 24000, 1000, N/A, 0, 40, 30\n'
        with patch.object(monitor, 'command', side_effect=[good, subprocess.TimeoutExpired('nvidia-smi', 12)]):
            d = monitor.snapshot(30)
        self.assertFalse(d['process_ok'])
        self.assertIsNone(d['gpus'][0]['util'])
        self.assertIn('failed', d['error'])
        json.dumps(d, allow_nan=False)


if __name__ == '__main__':
    unittest.main()
