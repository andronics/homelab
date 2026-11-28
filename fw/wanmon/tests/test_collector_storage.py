"""The collector on loopback (no test sends anything off the machine), retention and the hook."""

import datetime
import gzip
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from support import FOLDER, Memory, report, wanmon

LOOPBACK = ["--nexthop-target", "127.0.0.1", "--beyond1-target", "127.0.0.1",
            "--beyond2-target", "127.0.0.2", "--open-target", "127.0.0.1",
            "--new-targets", "127.0.0.1", "--tcp-port", "1", "--v6-gateway-target", "::1",
            "--v6-target", "::1", "--v6-dns-target", "::1"]
FAST = ["--sample-interval", "1", "--link-interval", "1", "--nexthop-interval", "0.2",
        "--beyond-interval", "0.2", "--open-interval", "0.3", "--new-interval", "0.5",
        "--v6-interval", "0.5", "--load-interval", "1", "--sources-interval", "1",
        "--ping-timeout", "0.3", "--dns-timeout", "0.3", "--tcp-timeout", "0.3"]


def broken(argv, timeout=5):
    raise FileNotFoundError(2, "no such command", argv[0])


class DnsServer(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.done = False

    def run(self):
        while not self.done:
            try:
                data, peer = self.sock.recvfrom(512)
            except OSError:
                continue
            self.sock.sendto(data[:2] + b"\x81\x80" + data[4:], peer)


class Local(wanmon.Collector):
    """DNS goes to the test's own server instead of port 53."""
    port = 0

    def udp_socket(self, target, source=None):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setblocking(False)
        sock.connect(("127.0.0.1", self.port))
        return sock


class Running(unittest.TestCase):
    def setUp(self):
        self.server = DnsServer()
        self.server.start()
        Local.port = self.server.sock.getsockname()[1]

    def tearDown(self):
        self.server.done = True
        self.server.join()
        self.server.sock.close()

    def collect(self, *extra, runner=broken):
        cfg = wanmon.parse_args(LOOPBACK + FAST + list(extra))
        collector = Local(cfg, Memory(), runner)
        with mock.patch.object(wanmon, "log"):
            collector.run()
        return collector.writer

    def test_probes_run_and_failures_are_recorded_not_fatal(self):
        writer = self.collect("--duration", "2.4")
        samples = [r for r in writer.records if r["type"] == "sample"]
        self.assertGreaterEqual(len(samples), 2)
        totals = report.totals(samples)
        self.assertGreater(totals["open"][0], 0)
        self.assertEqual(totals["open"][1], totals["open"][0])
        detail = [d for s in samples for d in s["probes"]["new"]["detail"]]
        udp = [d for d in detail if d["proto"] == "udp"]
        tcp = [d for d in detail if d["proto"] == "tcp"]
        self.assertTrue(udp and all(d["ok"] for d in udp))
        self.assertTrue(tcp and not any(d["ok"] for d in tcp))  # nothing listens
        self.assertGreater(totals["nexthop"][0], 0)  # raw sockets may be refused: recorded
        self.assertTrue(writer.events("error"))
        self.assertEqual(writer.records[-1]["event"], "stop")
        json.dumps(writer.records)

    def test_a_stalled_loop_is_a_gap(self):
        calls = []

        class Stalling(Local):
            def open_probe(self, now):
                calls.append(now)
                if len(calls) == 2:
                    time.sleep(0.8)
                super().open_probe(now)

        cfg = wanmon.parse_args(LOOPBACK + FAST + ["--duration", "2.5"])
        collector = Stalling(cfg, Memory(), broken)
        with mock.patch.object(wanmon, "log"), mock.patch.object(wanmon, "LOOP_LAG_LIMIT", 0.6):
            collector.run()
        self.assertGreaterEqual(collector.writer.events("gap")[0]["lag_s"], 0.6)

    def test_an_episode_traces_bursts_and_breaks_down(self):
        traced = []

        def runner(argv, timeout=5):
            if argv[0] == wanmon.TRACEROUTE:
                traced.append(argv)
                return 0, " 1  192.0.2.1  1.000 ms\n", ""
            return broken(argv)

        cfg = wanmon.parse_args(LOOPBACK)
        collector = Local(cfg, Memory(), runner)
        lost = {"sent": 10, "ok": 0, "ms": [], "errors": {}}
        probes = {name: dict(lost, sent=0) for name in ("v6_gateway", "v6_global", "v6_dns")}
        probes.update(new=dict(lost, sent=4), nexthop=lost, beyond={})
        for index in range(3):
            collector.judge(index, 1893456000.0 + index * 10, probes)
        [start] = collector.writer.events("episode_start")
        self.assertEqual(start["since"], wanmon.iso(1893456000))
        self.assertAlmostEqual(collector.burst_until - time.monotonic(), 60, delta=2)
        collector.tracer.join(5)
        collector.take_results()
        self.assertEqual(traced[0][1:], ["-n", "-q", "1", "-w", "2", "-m", "8", "1.1.1.1"])
        self.assertTrue(collector.writer.events("traceroute"))
        for _ in range(20):
            collector.do_burst(time.monotonic())
        self.assertEqual(collector.burst_count, 20)
        collector.do_burst(collector.burst_until + 0.1)  # after the first minute: none
        self.assertEqual(collector.burst_count, 20)
        for probe in list(collector.pending.values()):
            self.assertTrue(probe.burst)
            collector.finish(probe, False, time.monotonic(), "timeout")
        collector.selector.close()

    def test_the_reused_socket_is_recreated_only_after_repeated_failure(self):
        collector = Local(wanmon.defaults(), Memory())
        collector.open_probe(time.monotonic())
        first = collector.open_sock
        for _ in range(5):
            collector.open_result(False)
        collector.open_result(True)
        for _ in range(5):
            collector.open_result(False)
        self.assertIs(collector.open_sock, first)
        collector.open_result(False)
        self.assertIsNone(collector.open_sock)
        self.assertEqual(len(collector.writer.events("open_socket_recreated")), 1)
        collector.selector.close()

    def test_only_a_slow_answered_tcp_connect_is_a_resend(self):
        collector = Local(wanmon.defaults(), Memory())
        now = time.monotonic()
        index = collector.sample_at(now)
        for sent, ok, proto in ((now - 1.0, True, "tcp"), (now - 0.1, True, "tcp"),
                                (now - 3.0, False, "tcp"), (now - 1.0, True, "udp")):
            collector.record(wanmon.Probe("new", "192.0.2.1", sent, 3, index, proto), ok, now)
        self.assertEqual([d["resend"] for d in collector.samples[index]["new"]],
                         [True, False, False, False])
        collector.selector.close()

    def test_sigterm_stops_cleanly_and_files_are_private(self):
        with tempfile.TemporaryDirectory() as parent:
            folder = os.path.join(parent, "data")
            child = subprocess.Popen(
                [sys.executable, "-B", os.path.join(FOLDER, "wanmon.py"), "--data-dir", folder,
                 *LOOPBACK, *FAST], stderr=subprocess.DEVNULL)
            try:
                deadline = time.monotonic() + 10
                while time.monotonic() < deadline:
                    if os.path.isdir(folder) and any(
                            os.path.getsize(os.path.join(folder, n)) for n in os.listdir(folder)):
                        break
                    time.sleep(0.05)
                time.sleep(1.2)
                child.send_signal(signal.SIGTERM)
                self.assertEqual(child.wait(10), 0)
            finally:
                if child.poll() is None:
                    child.kill()
                    child.wait()
            self.assertEqual(stat.S_IMODE(os.stat(folder).st_mode), 0o700)
            names = os.listdir(folder)
            for name in names:
                self.assertEqual(stat.S_IMODE(os.stat(os.path.join(folder, name)).st_mode), 0o600)
            records, bad = report.load(report.input_files([], folder))
            self.assertEqual(bad, 0)
            self.assertEqual(records[-1]["event"], "stop")
            self.assertTrue(any(r["type"] == "sample" for r in records))


class Retention(unittest.TestCase):
    NOW = datetime.datetime(2030, 6, 15, 12, tzinfo=datetime.timezone.utc).timestamp()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = temporary.name
        self.folder = os.path.join(self.root, "data")
        os.mkdir(self.folder)

    def put(self, name, content=b"x\n"):
        with open(os.path.join(self.folder, name), "wb") as handle:
            handle.write(content)

    def names(self):
        return sorted(os.listdir(self.folder))

    def maintain(self, keep_days=90, keep_bytes=1 << 30):
        wanmon.maintain(self.folder, self.NOW, keep_days, keep_bytes)

    def test_finished_days_are_gzipped(self):
        self.put("2030-06-14.jsonl", b"a\n")
        self.put("2030-06-15.jsonl", b"b\n")
        self.maintain()
        self.assertEqual(self.names(), ["2030-06-14.jsonl.gz", "2030-06-15.jsonl"])
        path = os.path.join(self.folder, "2030-06-14.jsonl.gz")
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        # late lines of that day are added, nothing is overwritten
        self.put("2030-06-14.jsonl", b"c\n")
        self.maintain()
        with gzip.open(path, "rb") as handle:
            self.assertEqual(handle.read(), b"a\nc\n")

    def test_the_day_before_is_left_alone_just_after_midnight(self):
        self.put("2030-06-14.jsonl")
        midnight = datetime.datetime(2030, 6, 15, 0, 5, tzinfo=datetime.timezone.utc).timestamp()
        wanmon.maintain(self.folder, midnight, 90, 1 << 30)
        self.assertEqual(self.names(), ["2030-06-14.jsonl"])

    def test_old_files_still_go_when_compression_fails(self):
        self.put("2029-01-01.jsonl.gz")
        self.put("2030-06-14.jsonl")
        with mock.patch.object(wanmon, "compress", side_effect=OSError(28, "no space")):
            with self.assertRaises(OSError):
                self.maintain()
        self.assertEqual(self.names(), ["2030-06-14.jsonl"])

    def test_old_files_go_and_other_files_stay(self):
        others = ["notes.txt", "2029-01-01.json", "2029-01-01.jsonl.bak", "x2029-01-01.jsonl",
                  "2029-13-45.jsonl", "2029-01-01.jsonl.gz.tmp"]
        for name in others:
            self.put(name)
        outside = os.path.join(self.root, "2029-01-02.jsonl")
        with open(outside, "w") as handle:
            handle.write("keep")
        os.symlink(outside, os.path.join(self.folder, "2029-01-02.jsonl"))
        os.mkdir(os.path.join(self.folder, "2029-01-03.jsonl"))
        self.put("2029-01-04.jsonl.gz")
        self.put("2030-03-17.jsonl.gz")  # 90 days old: stays
        self.put("2030-03-16.jsonl.gz")  # older
        self.maintain()
        self.assertEqual(self.names(), sorted(others + [
            "2029-01-02.jsonl", "2029-01-03.jsonl", "2030-03-17.jsonl.gz"]))
        self.assertTrue(os.path.exists(outside))

    def test_oldest_first_beyond_the_size_limit(self):
        for day in (10, 11, 12):
            self.put(f"2030-06-{day}.jsonl.gz", bytes(1000))
        self.put("2030-06-15.jsonl", bytes(5000))
        self.put("big.bin", bytes(9000))
        self.maintain(keep_bytes=7500)
        self.assertEqual(self.names(), ["2030-06-11.jsonl.gz", "2030-06-12.jsonl.gz",
                                        "2030-06-15.jsonl", "big.bin"])
        self.maintain(keep_bytes=10)  # the current day is never deleted
        self.assertEqual(self.names(), ["2030-06-15.jsonl", "big.bin"])

    def test_writer_files_by_day_and_repairs_a_cut_line(self):
        self.put("2030-06-15.jsonl", b'{"cut')
        writer = wanmon.Writer(self.folder)
        writer.write({"ts": "2030-06-15T23:59:59.000Z"})
        writer.write({"ts": "2030-06-16T00:00:00.000Z"})
        writer.close()
        self.assertEqual(self.names(), ["2030-06-15.jsonl", "2030-06-16.jsonl"])
        with open(os.path.join(self.folder, "2030-06-15.jsonl")) as handle:
            self.assertEqual(len(handle.read().splitlines()), 2)

    def test_a_write_failure_does_not_raise(self):
        blocker = os.path.join(self.root, "file")
        open(blocker, "w").close()
        with mock.patch.object(wanmon, "log"):
            wanmon.Writer(blocker).write({"ts": "2030-06-15T00:00:00.000Z"})


class Options(unittest.TestCase):
    def test_every_setting_has_an_option(self):
        cfg = wanmon.parse_args(["--nexthop-target", "192.0.2.1", "--duration", "5"])
        self.assertEqual((cfg.nexthop_target, cfg.duration), ("192.0.2.1", 5))
        for name, value, _ in wanmon.SETTINGS:
            self.assertTrue(hasattr(cfg, name))

    def test_bad_values_are_refused(self):
        for argv in (["--beyond1-target", "example.com"], ["--new-interval", "0"],
                     ["--new-targets", ""]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                wanmon.parse_args(argv)

    def test_hook_is_valid_shell(self):
        subprocess.run(["sh", "-n", os.path.join(FOLDER, "99-wanmon")], check=True)


if __name__ == "__main__":
    unittest.main()
