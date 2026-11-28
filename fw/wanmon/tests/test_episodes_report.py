"""The episode start and end rules, the IPv6 state, each conclusion row, and the report."""

import gzip
import json
import os
import tempfile
import unittest

from support import report, wanmon


def figures(nexthop=(10, 10), b1=(10, 10), b2=(10, 10), new=(4, 4)):
    return {"new": new, "nexthop": nexthop, "beyond": {"192.0.2.10": b1, "192.0.2.20": b2}}


class Episodes(unittest.TestCase):
    def feed(self, tracker, samples):
        """Feed samples after those already fed; returns [(sample number, kind, info)]."""
        found = []
        for sample in samples:
            n = self.n
            outcome = tracker.update(n * 10, (n + 1) * 10, sample)
            if outcome:
                found.append((n, *outcome))
            self.n += 1
        return found

    def setUp(self):
        self.n = 0
        self.tracker = wanmon.EpisodeTracker()

    def test_clean_never_starts(self):
        self.assertEqual(self.feed(self.tracker, [figures()] * 20), [])

    def test_needs_30_seconds_of_samples(self):
        bad = figures(new=(4, 0))
        self.assertEqual(self.feed(self.tracker, [bad] * 2), [])
        [(n, kind, info)] = self.feed(self.tracker, [bad])
        self.assertEqual((n, kind, info["since"]), (2, "start", 0))

    def test_one_lost_ping_in_30_is_not_an_episode_two_are(self):
        lost = figures(nexthop=(10, 9))
        self.assertEqual(self.feed(self.tracker, [figures(), lost, figures(), figures()]), [])
        [(_, kind, info)] = self.feed(self.tracker, [lost, lost])[:1]
        self.assertEqual(kind, "start")
        self.assertIn("next hop", info["reasons"][0])

    def test_either_target_beyond(self):
        for sample in (figures(b1=(10, 9)), figures(b2=(10, 9))):
            self.setUp()
            found = self.feed(self.tracker, [figures(), sample, sample])
            self.assertEqual(found[0][1], "start")

    def test_new_connections_under_70_percent(self):
        enough = [figures(new=(4, 3))] * 4  # 9 of 12
        self.assertEqual(self.feed(self.tracker, enough), [])
        # 3 + 3 + 2 of 12 = 8 of 12
        self.assertEqual(self.feed(self.tracker, [figures(new=(4, 2))])[0][1], "start")

    def test_ends_after_60_clean_seconds(self):
        bad = figures(new=(4, 0))
        self.feed(self.tracker, [bad] * 3)
        # the bad samples stay in the 30 s window for two more samples
        self.assertEqual(self.feed(self.tracker, [figures()] * 7), [])
        [(n, kind, info)] = self.feed(self.tracker, [figures()])
        self.assertEqual((kind, n), ("end", 10))
        self.assertEqual(info["last_bad"], (n - 5) * 10)
        self.assertEqual(n * 10 + 10 - info["last_bad"], 60)
        self.assertFalse(self.tracker.active)

    def test_trouble_restarts_the_clean_time(self):
        bad = figures(new=(4, 0))
        self.feed(self.tracker, [bad] * 3 + [figures()] * 6 + [bad])
        found = self.feed(self.tracker, [figures()] * 7)
        self.assertEqual(found, [])
        self.assertEqual(self.feed(self.tracker, [figures()])[0][1], "end")

    def test_a_sample_without_probes_and_a_gap_are_not_clean(self):
        bad = figures(new=(4, 0))
        nothing = figures((0, 0), (0, 0), (0, 0), (0, 0))
        self.feed(self.tracker, [bad] * 3 + [figures()] * 5)
        self.tracker.gap()
        self.assertEqual(self.feed(self.tracker, [figures()] * 5), [])
        self.assertEqual(self.feed(self.tracker, [figures()])[0][1], "end")
        self.setUp()
        self.feed(self.tracker, [bad] * 3 + [nothing] * 20)
        self.assertTrue(self.tracker.active)


class Ipv6(unittest.TestCase):
    def test_changes_after_three_in_a_row(self):
        tracker = wanmon.Ipv6Tracker()
        seen = [tracker.update(2, ok, n) for n, ok in
                enumerate([0, 0, 0, 2, 2, 0, 1, 1, 1])]
        self.assertEqual([s for s in seen if s], [("failing", 0), ("working", 6)])
        self.assertIsNone(tracker.update(0, 0, 9))


def layers(nexthop=True, beyond=True, opened=True, new=True, v6=True):
    def pair(fine, sent=30):
        return (sent, sent if fine else 0)
    return {"nexthop": pair(nexthop), "open": pair(opened, 6), "new": pair(new, 12),
            "beyond": {"192.0.2.10": pair(beyond), "192.0.2.20": pair(beyond)}, "v6": pair(v6, 6)}


class Conclusions(unittest.TestCase):
    def test_link(self):
        self.assertEqual(report.conclude(layers(False, False, False, False, False)), report.LINK)

    def test_provider_beyond_the_gateway(self):
        self.assertEqual(report.conclude(layers(True, False, False, False)), report.PROVIDER)

    def test_new_connections_refused(self):
        self.assertEqual(report.conclude(layers(new=False)), report.REFUSED)
        self.assertEqual(report.conclude(layers(new=False, v6=False)), report.REFUSED)

    def test_ipv6_only(self):
        self.assertEqual(report.conclude(layers(v6=False)), report.V6_ONLY)

    def test_missing_records(self):
        self.assertEqual(report.conclude(layers(new=False), missing=True), report.STALLED)

    def test_everything_else_is_mixed(self):
        self.assertEqual(report.conclude(layers()), report.MIXED)
        self.assertEqual(report.conclude(layers(nexthop=False)), report.MIXED)
        self.assertEqual(report.conclude(layers(opened=False, new=False)), report.MIXED)
        one_target = layers(opened=False, new=False)
        one_target["beyond"]["192.0.2.10"] = (30, 0)
        self.assertEqual(report.conclude(one_target), report.MIXED)
        unknown = layers(new=False)
        unknown["nexthop"] = (0, 0)
        self.assertEqual(report.conclude(unknown), report.MIXED)


def stat(sent, ok, ms=2.0):
    return {"sent": sent, "ok": ok, "ms": [ms] * ok, "errors": {}}


def sample(n, new_ok=4, ping_ok=10, sessions=None):
    ts = wanmon.iso(1893456000 + n * 10)  # 2030-01-01
    return {"type": "sample", "ts": ts, "dur": 10.0, "probes": {
        "nexthop": stat(10, ping_ok), "open": stat(2, 2),
        "beyond": {"192.0.2.10": stat(10, ping_ok), "192.0.2.20": stat(10, ping_ok)},
        "new": {**stat(4, new_ok), "resend": 1, "detail": []},
        "v6_gateway": stat(1, 1), "v6_global": stat(1, 0), "v6_dns": stat(1, 0)},
        "link": None, "pf": {"states": 10, "inserts": 10, "new_per_s": 30.0},
        "sources": {"total": sessions, "top": [["100.64.1.10", 5]]} if sessions else None}


def event(n, name, **fields):
    return {"type": "event", "ts": wanmon.iso(1893456000 + n * 10 + 3), "event": name, **fields}


def at(n):
    return wanmon.iso(1893456000 + n * 10)


class Report(unittest.TestCase):
    def records(self, skip=()):
        records = [sample(n, new_ok=0 if 6 <= n < 12 else 4, sessions=600 if n % 6 == 0 else None)
                   for n in range(30) if n not in skip]
        records += [
            event(8, "episode_start", since=at(6), reasons=["new connections 0/12"]),
            event(9, "episode_breakdown", internet_sessions=600, recent=90,
                  sources=[["100.64.1.11", 70]],
                  top=[{"source": "100.64.1.11", "dport": 443, "count": 65}]),
            event(19, "episode_end", last_bad=at(14)),
            event(3, "ipv6", state="failing", since=at(0)),
        ]
        return records

    def run_report(self, records, **kwargs):
        with tempfile.TemporaryDirectory() as folder:
            plain = os.path.join(folder, "2030-01-01.jsonl")
            with open(plain, "w") as handle:
                handle.write("".join(json.dumps(r) + "\n" for r in records[:10]))
                handle.write('{"cut short')
            with gzip.open(plain + ".gz", "wt") as handle:
                handle.write("".join(json.dumps(r) + "\n" for r in records[9:]))
            loaded, bad = report.load(report.input_files([], folder), **kwargs)
        return loaded, bad, report.report(loaded, bad)

    def test_episode_and_tables(self):
        records, bad, text = self.run_report(self.records())
        self.assertEqual((len(records), bad), (34, 1))
        [episode] = report.episodes(records)
        self.assertEqual(episode["conclusion"], report.REFUSED)
        self.assertEqual(episode["worst"]["new"], 100.0)
        self.assertTrue(episode["source"].startswith("100.64.1.11, 70 sessions"))
        self.assertIn("start 2030-01-01 00:01:00", text)
        self.assertIn("2030-01-01 00:00", text)
        self.assertIn("500-999", text)  # sessions bucket
        self.assertIn("25-49", text)  # new states per second bucket
        self.assertIn("IPv6 failing", text)
        self.assertIn("Gaps\nnone", text)

    def test_ipv6_only_period(self):
        records, _, text = self.run_report([sample(n) for n in range(12)] +
                                           [event(3, "ipv6", state="failing", since=at(0))])
        self.assertIn(f"conclusion: {report.V6_ONLY}", text.split("IPv6 changes")[1])

    def test_missing_records(self):
        records, _, text = self.run_report(self.records(skip=(9, 10)))
        self.assertEqual(report.episodes(records)[0]["conclusion"], report.STALLED)
        self.assertIn("no records for 20 s", text)

    def test_episode_without_an_end(self):
        records = [r for r in self.records() if r.get("event") != "episode_end"]
        records, _, text = self.run_report(records)
        self.assertIn("no end recorded", text)

    def test_since_and_until(self):
        records, _, _ = self.run_report(self.records(), since=report.parse_time(at(20)),
                                        until=report.parse_time(at(25)))
        self.assertEqual(len(records), 5)
        records, _, text = self.run_report(self.records(),
                                           since=report.parse_time("2030-01-02"))
        self.assertEqual(text, "No samples in this range.")

    def test_percentile(self):
        self.assertEqual(report.percentile(list(range(1, 101)), 0.95), 95)
        self.assertEqual(report.percentile([4.0], 0.95), 4.0)
        self.assertIsNone(report.percentile([], 0.95))


if __name__ == "__main__":
    unittest.main()
