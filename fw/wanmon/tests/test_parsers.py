"""Parsers (route, netstat, arp, ifconfig, pfctl) on made-up output, and the packets."""

import struct
import unittest

from support import wanmon

ROUTE4 = """\
   route to: default
destination: default
       mask: default
    gateway: 203.0.113.1
        fib: 0
  interface: em9
      flags: <UP,GATEWAY,DONE,STATIC>
 recvpipe  sendpipe  ssthresh  rtt,msec    mtu        weight    expire
       0         0         0         0      1500         1         0
"""

ROUTE6 = ROUTE4.replace("203.0.113.1", "2001:db8::1%em9")

NETSTAT = """\
Name    Mtu Network       Address              Ipkts Ierrs Idrop     Ibytes    Opkts Oerrs     Obytes  Coll  Drop
em9    1500 <Link#2>      00:00:5e:00:53:01     1000     2     3     400000      900     4     300000     0     5
em9       - 203.0.113.0/24 203.0.113.9            50     -     -       4000       60     -       5000     -     -
"""

PF_INFO = """\
Status: Enabled for 0 days 01:00:00           Debug: Urgent

State Table                          Total             Rate
  current entries                      120
  searches                            5000           10.0/s
  inserts                              700            2.0/s
  removals                             580            2.0/s
Source Tracking Table
  current entries                        7
  inserts                                9            0.0/s
Counters
  match                                800            1.0/s
  state-mismatch                        11            0.0/s
  state-limit                            0            0.0/s
  map-failed                             2            0.0/s
"""

OURS = "203.0.113.9"
STATES = """\
all tcp 100.64.0.20:443 <- 100.64.1.10:50000       ESTABLISHED:ESTABLISHED
all tcp 203.0.113.9:6000 (100.64.1.10:50000) -> 198.51.100.7:443       ESTABLISHED:ESTABLISHED
all udp 203.0.113.9:6001 (100.64.1.10:50001) -> 198.51.100.8:53       MULTIPLE:SINGLE
all tcp 203.0.113.9:6002 (100.64.1.11:50002) -> 198.51.100.7:443       FIN_WAIT_2:FIN_WAIT_2
all udp 203.0.113.9:6003 (203.0.113.9:50003) -> 198.51.100.8:53       MULTIPLE:SINGLE
all udp 203.0.113.9:50004 -> 198.51.100.8:53       MULTIPLE:SINGLE
all tcp 100.64.0.30:80 (203.0.113.9:80) <- 198.51.100.9:41000       ESTABLISHED:ESTABLISHED
all tcp 192.0.2.50:7000 (100.64.1.12:50005) -> 198.51.100.7:443       ESTABLISHED:ESTABLISHED
all udp 2001:db8::5[546] -> 2001:db8::6[547]       SINGLE:NO_TRAFFIC
"""


def verbose(text, ages):
    lines = []
    for line, age in zip(text.splitlines(), ages):
        lines += [line, "   [100 + 200]  [300 + 400]",
                  f"   age {age}, expires in 00:00:10, 1:1 pkts, 60:60 bytes, rule 1"]
    return "\n".join(lines)


class Routes(unittest.TestCase):
    def test_default_route(self):
        self.assertEqual(wanmon.parse_route(ROUTE4),
                         {"gateway": "203.0.113.1", "interface": "em9"})
        self.assertEqual(wanmon.parse_route(ROUTE6)["gateway"], "2001:db8::1%em9")

    def test_no_route(self):
        self.assertEqual(wanmon.parse_route("route: route has not been found\n"),
                         {"gateway": None, "interface": None})

    def test_junk(self):
        with self.assertRaises(wanmon.ParseError):
            wanmon.parse_route("usage: route\n")


class Interface(unittest.TestCase):
    def test_netstat_link_row(self):
        counters = wanmon.parse_netstat(NETSTAT)
        self.assertEqual((counters["ipkts"], counters["ierrs"], counters["idrop"],
                          counters["obytes"], counters["odrop"]), (1000, 2, 3, 300000, 5))

    def test_netstat_link_row_without_an_address(self):
        text = NETSTAT.replace("00:00:5e:00:53:01", " " * 17)
        self.assertEqual(wanmon.parse_netstat(text)["opkts"], 900)

    def test_netstat_junk(self):
        with self.assertRaises(wanmon.ParseError):
            wanmon.parse_netstat("netstat: no such interface\n")

    def test_arp(self):
        line = "? (203.0.113.1) at 00:00:5e:00:53:aa on em9 expires in 600 seconds [ethernet]\n"
        self.assertEqual(wanmon.parse_arp(line), "00:00:5e:00:53:aa")
        self.assertIsNone(wanmon.parse_arp("? (203.0.113.1) at (incomplete) on em9 [ethernet]\n"))
        self.assertIsNone(wanmon.parse_arp("203.0.113.1 (203.0.113.1) -- no entry\n"))
        with self.assertRaises(wanmon.ParseError):
            wanmon.parse_arp("arp: something else")

    def test_ifconfig(self):
        text = ("em9: flags=8843<UP> metric 0 mtu 1500\n\tether 00:00:5e:00:53:01\n"
                "\tinet 203.0.113.9 netmask 0xffffff00 broadcast 203.0.113.255\n"
                "\tstatus: no carrier\n")
        self.assertEqual(wanmon.parse_ifconfig(text),
                         {"addresses": ["203.0.113.9"], "status": "no carrier"})

    def test_global_ipv6_addresses(self):
        text = ("em0: flags=8843<UP>\n"
                "\tinet6 fe80::1%em0 prefixlen 64 scopeid 0x1\n"
                "\tinet6 2001:db8:1::2 prefixlen 64 autoconf temporary\n"
                "\tinet6 2001:db8:1::3 prefixlen 64 deprecated\n"
                "lo0: flags=8049<UP>\n"
                "\tinet6 ::1 prefixlen 128\n"
                "\tinet6 2001:db8:2::1 prefixlen 64\n")
        self.assertEqual(wanmon.parse_global6(text), ["2001:db8:2::1", "2001:db8:1::2"])


class ReadLink(unittest.TestCase):
    def runner(self, broken=()):
        def run(argv, timeout=5):
            tool = argv[0].rsplit("/", 1)[1]
            if tool in broken:
                raise TimeoutError("timed out")
            if tool == "route":
                return 0, ROUTE6 if "-6" in argv else ROUTE4, ""
            if tool == "netstat":
                return 0, NETSTAT, ""
            if tool == "ifconfig":
                return 0, "em9: flags=1<UP>\n\tinet 203.0.113.9 netmask 0xffffff00\n", ""
            return 0, "? (203.0.113.1) at 00:00:5e:00:53:aa on em9 [ethernet]\n", ""
        return run

    def test_all_read(self):
        result, errors = wanmon.read_link(self.runner(), None)
        self.assertEqual(errors, [])
        self.assertEqual((result["interface"], result["gw4"], result["mac"], result["addresses"]),
                         ("em9", "203.0.113.1", "00:00:5e:00:53:aa", ["203.0.113.9"]))

    def test_a_failed_command_leaves_its_field_out(self):
        result, errors = wanmon.read_link(self.runner(broken=("arp",)), None)
        self.assertNotIn("mac", result)
        self.assertEqual(len(errors), 1)
        result, errors = wanmon.read_link(self.runner(broken=("route",)), "em9")
        self.assertNotIn("gw4", result)
        self.assertIn("counters", result)

    def test_changes_become_events(self):
        from support import Memory
        collector = wanmon.Collector(wanmon.defaults(), Memory(), self.runner())
        base = {"interface": "em9", "gw4": "203.0.113.1", "mac": "00:00:5e:00:53:aa",
                "addresses": ["203.0.113.9"]}
        collector.got_link(0, (base, []))
        collector.got_link(0, ({"interface": "em9"}, []))
        self.assertEqual(collector.writer.events("link_change"), [])
        collector.got_link(0, ({**base, "gw4": "203.0.113.2", "mac": None,
                                "addresses": ["203.0.113.10"]}, []))
        self.assertEqual([e["field"] for e in collector.writer.events("link_change")],
                         ["gw4", "mac", "addresses"])


class Pf(unittest.TestCase):
    def test_info(self):
        info = wanmon.parse_pf_info(PF_INFO)
        self.assertEqual((info["states"], info["inserts"]), (120, 700))
        self.assertEqual(info["counters"],
                         {"state-mismatch": 11, "state-limit": 0, "map-failed": 2})

    def test_info_junk(self):
        with self.assertRaises(wanmon.ParseError):
            wanmon.parse_pf_info("pfctl: Operation not permitted")

    def test_endpoints(self):
        self.assertEqual(wanmon.split_endpoint("192.0.2.1:53"), ("192.0.2.1", 53))
        self.assertEqual(wanmon.split_endpoint("2001:db8::1[443]"), ("2001:db8::1", 443))

    def test_internet_sessions(self):
        sessions = wanmon.internet_sessions(STATES, [OURS])
        self.assertEqual([s["source"] for s in sessions],
                         ["100.64.1.10", "100.64.1.10", "100.64.1.11", OURS])
        self.assertEqual([s["dport"] for s in sessions], [443, 53, 443, 53])
        # the firewall's own sessions are not a home source
        self.assertEqual(wanmon.source_counts(sessions, [OURS], 8),
                         [["100.64.1.10", 2], ["100.64.1.11", 1]])

    def test_breakdown_of_recent_sessions(self):
        ages = ["00:05:00", "00:00:30", "00:02:00", "00:02:01", "00:00:01", "00:00:01",
                "00:00:01", "00:00:01", "30:00:00"]
        sessions = wanmon.internet_sessions(verbose(STATES, ages), [OURS])
        self.assertEqual([s["age"] for s in sessions], [30, 120, 121, 1])
        found = wanmon.breakdown(sessions, [OURS], 120, 15, 8)
        self.assertEqual((found["internet_sessions"], found["recent"]), (4, 2))
        self.assertEqual(found["sources"], [["100.64.1.10", 2]])
        self.assertEqual(found["top"][0],
                         {"source": "100.64.1.10", "dport": 443, "count": 1})


class Packets(unittest.TestCase):
    def reply(self, ident, seq, kind=0, v6=False):
        body = struct.pack("!BBHHH", 129 if v6 else kind, 0, 0, ident, seq) + b"data"
        if v6:
            return body
        return bytes([0x45]) + bytes(19) + body

    def test_echo_request(self):
        packet = wanmon.build_echo(0x1234, 7)
        self.assertEqual(struct.unpack("!BBHHH", packet[:8])[0::3], (8, 0x1234))
        self.assertEqual(wanmon.checksum(packet), 0)
        self.assertEqual(wanmon.checksum(wanmon.build_echo(1, 2, payload=b"odd")), 0)
        v6 = wanmon.build_echo(0x1234, 7, v6=True)
        self.assertEqual(struct.unpack("!BBHHH", v6[:8]), (128, 0, 0, 0x1234, 7))

    def test_reply_matching(self):
        self.assertEqual(wanmon.parse_echo_reply(self.reply(5, 9)), (5, 9))
        self.assertEqual(wanmon.parse_echo_reply(self.reply(5, 9, v6=True), v6=True), (5, 9))
        # a longer IP header
        long_header = bytes([0x46]) + bytes(23) + self.reply(5, 9)[20:]
        self.assertEqual(wanmon.parse_echo_reply(long_header), (5, 9))
        self.assertIsNone(wanmon.parse_echo_reply(self.reply(5, 9, kind=8)))  # a request
        self.assertIsNone(wanmon.parse_echo_reply(self.reply(5, 9, kind=3)))  # unreachable
        self.assertIsNone(wanmon.parse_echo_reply(b"\x45short"))
        self.assertIsNone(wanmon.parse_echo_reply(wanmon.build_echo(5, 9, v6=True), v6=True))

    def test_a_reply_must_match_identifier_sequence_and_source(self):
        from support import Memory
        collector = wanmon.Collector(wanmon.defaults(), Memory())
        probe = wanmon.Probe("nexthop", "192.0.2.1", 0.0, 2.0, 0)
        probe.key = ("icmp", 9)
        collector.pending[probe.key] = probe
        queue = [(self.reply((collector.ident + 1) & 0xFFFF, 9), ("192.0.2.1", 0)),
                 (self.reply(collector.ident, 8), ("192.0.2.1", 0)),
                 (self.reply(collector.ident, 9), ("192.0.2.2", 0))]

        class Sock:
            def recvfrom(self, size):
                if not queue:
                    raise BlockingIOError
                return queue.pop(0)

        collector.read_icmp("v4", Sock(), 0.0)
        self.assertIn(probe.key, collector.pending)
        queue.append((self.reply(collector.ident, 9), ("192.0.2.1", 0)))
        collector.read_icmp("v4", Sock(), 0.0)
        self.assertNotIn(probe.key, collector.pending)
        collector.selector.close()

    def test_scoped_addresses_match(self):
        self.assertTrue(wanmon.same_address("2001:db8::1%em9", "2001:DB8:0::1"))
        self.assertFalse(wanmon.same_address("2001:db8::1", "2001:db8::2"))

    def test_dns(self):
        query = wanmon.build_query(0xABCD, "example.com")
        self.assertEqual(query[12:], b"\x07example\x03com\x00\x00\x01\x00\x01")
        self.assertIsNone(wanmon.dns_reply_id(query))  # a query is not a response
        response = query[:2] + b"\x81\x80" + query[4:]
        self.assertEqual(wanmon.dns_reply_id(response), 0xABCD)
        self.assertIsNone(wanmon.dns_reply_id(b"\x00"))


if __name__ == "__main__":
    unittest.main()
