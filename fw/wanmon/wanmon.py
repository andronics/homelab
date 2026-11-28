#!/usr/local/bin/python3
"""wanmon: continuously test a firewall's connection to its next hop and beyond.

Runs as root on an OPNsense (FreeBSD) firewall, standard library only. It writes one JSON object per
line to a file per UTC day: a "sample" record per sample interval and "event" records. It never
alerts; wanmon-report.py reads the files. README.md says what each layer answers.
"""

import argparse
import datetime
import errno
import gzip
import ipaddress
import json
import os
import queue
import random
import re
import selectors
import signal
import socket
import stat
import struct
import subprocess
import sys
import threading
import time
from collections import Counter, deque

# --- Settings: every default is here, and each has a command-line option (--data-dir, ...). ------
SETTINGS = (
    ("data_dir", "/var/db/wanmon", "directory for the data files"),
    # rates, in seconds
    ("sample_interval", 10.0, "length of one sample record"),
    ("link_interval", 10.0, "interface counters, gateways, ARP entry and address"),
    ("nexthop_interval", 1.0, "ping of the IPv4 default gateway"),
    ("beyond_interval", 1.0, "ping of each target beyond the gateway"),
    ("open_interval", 5.0, "DNS query on the one reused UDP socket"),
    ("new_interval", 10.0, "one round of new connections (a DNS query per target and one TCP)"),
    ("v6_interval", 10.0, "one round of IPv6 probes"),
    ("load_interval", 10.0, "pf state count and inserts"),
    ("sources_interval", 60.0, "internet sessions per home source"),
    # targets (IP addresses)
    ("nexthop_target", "", "ping this instead of the current IPv4 default gateway"),
    ("beyond1_target", "1.1.1.1", "first ping target beyond the gateway"),
    ("beyond2_target", "8.8.8.8", "second ping target beyond the gateway"),
    ("open_target", "1.1.1.1", "resolver for the reused UDP socket"),
    ("new_targets", "1.1.1.1,8.8.8.8,9.9.9.9", "resolvers for new connections, comma-separated"),
    ("tcp_port", 443, "port of the new TCP connection"),
    ("dns_name", "example.com", "name asked for in every DNS query"),
    ("v6_gateway_target", "", "ping this instead of the current IPv6 default gateway"),
    ("v6_target", "2606:4700:4700::1111", "global IPv6 ping target"),
    ("v6_dns_target", "2606:4700:4700::1111", "IPv6 resolver"),
    # limits
    ("ping_timeout", 2.0, "seconds before a ping is lost"),
    ("dns_timeout", 2.0, "seconds before a DNS query is lost"),
    ("tcp_timeout", 3.0, "seconds before a TCP connect has failed"),
    ("resend_after", 0.9, "a TCP connect slower than this counts as a resend"),
    ("open_failures", 6, "failures in a row before the reused socket is recreated"),
    # episodes
    ("episode_window", 30.0, "seconds the start rule looks back over"),
    ("new_success_min", 0.70, "an episode starts when new-connection success is under this"),
    ("ping_loss_max", 0.05, "an episode starts when ping loss is over this"),
    ("episode_clean", 60.0, "seconds without the start condition that end an episode"),
    ("burst_probes", 20, "extra new connections per sample interval at an episode's start"),
    ("burst_seconds", 60.0, "how long the extra new connections last"),
    ("breakdown_age", 120, "a session opened within this many seconds counts as recent"),
    ("breakdown_top", 15, "rows of recent sessions per source and destination port"),
    ("sources_top", 8, "home sources listed"),
    # retention
    ("keep_days", 90, "delete data files older than this"),
    ("keep_bytes", 1 << 30, "then delete the oldest beyond this total size"),
)

ROUTE = "/sbin/route"
NETSTAT = "/usr/bin/netstat"
ARP = "/usr/sbin/arp"
IFCONFIG = "/sbin/ifconfig"
PFCTL = "/sbin/pfctl"
TRACEROUTE = "/usr/sbin/traceroute"
TRACEROUTE_TARGET = "1.1.1.1"
COMMAND_TIMEOUT = 5.0
LOOP_LAG_LIMIT = 5.0
IPV6_STREAK = 3  # samples in a row before IPv6 is called working or failing
ERROR_EVENT_EVERY = 60.0

DATA_NAME = re.compile(r"(\d{4}-\d{2}-\d{2})\.jsonl(\.gz)?")
PF_COUNTERS = ("short", "memory", "congestion", "state-mismatch", "state-insert", "state-limit",
               "src-limit", "map-failed")
ICMP4_ECHO, ICMP4_REPLY, ICMP6_ECHO, ICMP6_REPLY = 8, 0, 128, 129


def defaults():
    return argparse.Namespace(**{name: value for name, value, _ in SETTINGS})


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    for name, value, text in SETTINGS:
        parser.add_argument("--" + name.replace("_", "-"), type=type(value), default=value,
                            help=f"{text} (default: {value!r})")
    parser.add_argument("--duration", type=float, default=0.0,
                        help="stop after this many seconds (default: run until stopped)")
    cfg = parser.parse_args(argv)
    for name, value, _ in SETTINGS:
        if name.endswith(("_interval", "_timeout")) and getattr(cfg, name) <= 0:
            parser.error(f"--{name.replace('_', '-')} must be above 0")
    try:
        for target in [cfg.beyond1_target, cfg.beyond2_target, cfg.open_target,
                       *split_targets(cfg.new_targets), cfg.nexthop_target or "192.0.2.1"]:
            ipaddress.IPv4Address(target)
        for target in [cfg.v6_target, cfg.v6_dns_target, cfg.v6_gateway_target or "::1"]:
            ipaddress.IPv6Address(target.split("%")[0])
    except ValueError as exc:
        parser.error(f"targets must be IP addresses: {exc}")
    if not split_targets(cfg.new_targets):
        parser.error("--new-targets needs at least one address")
    return cfg


def split_targets(text):
    return [t.strip() for t in text.split(",") if t.strip()]


def iso(epoch):
    moment = datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc)
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def error_name(exc):
    code = getattr(exc, "errno", None)
    return errno.errorcode.get(code, str(code)) if code else type(exc).__name__


# --- Packets -------------------------------------------------------------------------------------

def checksum(data):
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def build_echo(ident, seq, v6=False, payload=b"wanmon".ljust(48, b".")):
    """An echo request. For ICMPv6 the checksum is left at 0: the kernel fills it."""
    kind = ICMP6_ECHO if v6 else ICMP4_ECHO
    header = struct.pack("!BBHHH", kind, 0, 0, ident, seq)
    if v6:
        return header + payload
    return struct.pack("!BBHHH", kind, 0, checksum(header + payload), ident, seq) + payload


def parse_echo_reply(data, v6=False):
    """(ident, seq) of an echo reply, else None. An IPv4 raw socket hands over the IP header too."""
    if not v6:
        if len(data) < 20 or data[0] >> 4 != 4:
            return None
        data = data[(data[0] & 0x0F) * 4:]
    if len(data) < 8:
        return None
    kind, code, _, ident, seq = struct.unpack("!BBHHH", data[:8])
    if kind != (ICMP6_REPLY if v6 else ICMP4_REPLY) or code != 0:
        return None
    return ident, seq


def same_address(a, b):
    try:
        return ipaddress.ip_address(a.split("%")[0]) == ipaddress.ip_address(b.split("%")[0])
    except ValueError:
        return False


def build_query(txid, name):
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in name.strip(".").split(".") if p)
    return struct.pack("!6H", txid, 0x0100, 1, 0, 0, 0) + labels + b"\0" + struct.pack("!2H", 1, 1)


def dns_reply_id(data):
    """The transaction id of a DNS response, else None."""
    if len(data) < 12:
        return None
    txid, flags = struct.unpack("!2H", data[:4])
    return txid if flags & 0x8000 else None


# --- Parsers -------------------------------------------------------------------------------------

class ParseError(ValueError):
    pass


def parse_route(text):
    """`route -n get default`: {"gateway", "interface"}, or both None when there is no route."""
    if "not been found" in text or "not in table" in text:
        return {"gateway": None, "interface": None}
    fields = dict(re.findall(r"^\s*(gateway|interface):\s*(\S+)\s*$", text, re.M))
    if "interface" not in fields:
        raise ParseError("route: no interface line")
    return {"gateway": fields.get("gateway"), "interface": fields["interface"]}


NETSTAT_FIELDS = ("ipkts", "ierrs", "idrop", "ibytes", "opkts", "oerrs", "obytes", "coll", "odrop")


def parse_netstat(text):
    """The counters of the <Link> row of `netstat -I <if> -b -d -n`."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 12 and parts[2].startswith("<Link"):
            values = parts[-len(NETSTAT_FIELDS):]
            if all(v.isdigit() or v == "-" for v in values):
                return {k: None if v == "-" else int(v) for k, v in zip(NETSTAT_FIELDS, values)}
    raise ParseError("netstat: no link row")


def parse_arp(text):
    """The MAC address in `arp -n <address>`, or None when there is no complete entry."""
    found = re.search(r"\) at ([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5}) ", text)
    if found:
        return found.group(1).lower()
    if "no entry" in text or "(incomplete)" in text:
        return None
    raise ParseError("arp: unrecognised output")


def parse_ifconfig(text):
    """IPv4 addresses and link status of one interface."""
    if "flags=" not in text:
        raise ParseError("ifconfig: unrecognised output")
    status = re.search(r"^\s*status:\s*(.+?)\s*$", text, re.M)
    return {"addresses": re.findall(r"^\s*inet (\d+\.\d+\.\d+\.\d+)", text, re.M),
            "status": status.group(1) if status else None}


def parse_global6(text):
    """Usable global (2000::/3) addresses on any interface in `ifconfig -a`, stable ones first."""
    network = ipaddress.IPv6Network("2000::/3")
    found = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] != "inet6":
            continue
        if {"deprecated", "tentative", "duplicated", "detached", "anycast"} & set(parts[2:]):
            continue
        address = parts[1].split("%")[0]
        try:
            if ipaddress.IPv6Address(address) not in network:
                continue
        except ValueError:
            continue
        found.append(("temporary" in parts, address))
    return [address for _, address in sorted(found, key=lambda item: item[0])]


def parse_pf_info(text):
    """`pfctl -si`: current states, the inserts total and some counters."""
    values = {}
    for line in text.splitlines():
        found = re.match(r"\s+([a-z][a-z -]*?)\s{2,}(\d+)\b", line)
        if found:  # the state table comes first; a later table may reuse its row names
            values.setdefault(found.group(1), int(found.group(2)))
    if "current entries" not in values or "inserts" not in values:
        raise ParseError("pfctl -si: no state table figures")
    return {"states": values["current entries"], "inserts": values["inserts"],
            "counters": {k: values[k] for k in PF_COUNTERS if k in values}}


def split_endpoint(text):
    """("address", port) from pf's "a.b.c.d:80" or "v6addr[80]"."""
    found = re.fullmatch(r"(.+)\[(\d+)\]", text)
    if not found:
        found = re.fullmatch(r"([^:]+):(\d+)", text)
    return (found.group(1), int(found.group(2))) if found else (text, None)


def internet_sessions(text, wan_addresses):
    """Sessions in `pfctl -ss` (or -v) output that were translated to our internet address.

    Such a line reads: if proto OURS:port (SOURCE:port) -> DEST:port STATE. With -v, the "age"
    line that follows gives each session's age in seconds.
    """
    ours = set(wan_addresses)
    sessions, current = [], None
    for line in text.splitlines():
        if line[:1].isspace():
            age = re.match(r"\s+age (\d+):(\d\d):(\d\d)", line)
            if age and current is not None:
                h, m, s = map(int, age.groups())
                current["age"] = h * 3600 + m * 60 + s
            continue
        current = None
        parts = line.split()
        if len(parts) < 6 or not parts[3].startswith("(") or parts[4] != "->":
            continue
        if split_endpoint(parts[2])[0] not in ours:
            continue
        current = {"source": split_endpoint(parts[3].strip("()"))[0],
                   "dport": split_endpoint(parts[5])[1], "age": None}
        sessions.append(current)
    return sessions


def source_counts(sessions, wan_addresses, top):
    """Sessions per home source; the firewall's own are not a home source."""
    counts = Counter(s["source"] for s in sessions if s["source"] not in set(wan_addresses))
    return [[source, n] for source, n in counts.most_common(top)]


def breakdown(sessions, wan_addresses, max_age, top, top_sources):
    ours = set(wan_addresses)
    recent = [s for s in sessions
              if s["age"] is not None and s["age"] <= max_age and s["source"] not in ours]
    pairs = Counter((s["source"], s["dport"]) for s in recent)
    return {"internet_sessions": len(sessions), "recent": len(recent),
            "sources": source_counts(recent, ours, top_sources),
            "top": [{"source": a, "dport": p, "count": n} for (a, p), n in pairs.most_common(top)]}


# --- Commands ------------------------------------------------------------------------------------

def run_command(argv, timeout=COMMAND_TIMEOUT):
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout,
                          stdin=subprocess.DEVNULL, env={**os.environ, "LC_ALL": "C"})
    return done.returncode, done.stdout, done.stderr


def checked(runner, argv):
    code, out, err = runner(argv)
    if code != 0:
        raise RuntimeError(f"{os.path.basename(argv[0])} exit {code}: {err.strip()[:200]}")
    return out


def read_link(runner, last_interface):
    """Gateways, interface, counters, ARP entry and address. A field that could not be read is
    left out (and reported), so a failed command never looks like a change."""
    result, errors = {}, []

    def attempt(name, fn):
        try:
            return fn()
        except Exception as exc:  # recorded by the caller; the collector goes on
            errors.append(f"{name}: {exc}")
            return None

    def route(extra):
        code, out, err = runner([ROUTE, *extra, "-n", "get", "default"])
        parsed = parse_route(out + err)
        if code != 0 and parsed["interface"] is not None:
            raise RuntimeError(f"route exit {code}")
        return parsed

    r4 = attempt("route", lambda: route([]))
    r6 = attempt("route -6", lambda: route(["-6"]))
    if r4:
        result["gw4"] = r4["gateway"]
    if r6:
        result["gw6"] = r6["gateway"]
    interface = (r4 or {}).get("interface") or (r6 or {}).get("interface") or last_interface
    if interface:
        result["interface"] = interface
        counters = attempt("netstat", lambda: parse_netstat(
            checked(runner, [NETSTAT, "-I", interface, "-b", "-d", "-n"])))
        if counters:
            result["counters"] = counters
        config = attempt("ifconfig", lambda: parse_ifconfig(checked(runner, [IFCONFIG, interface])))
        if config:
            result["addresses"] = config["addresses"]
            result["status"] = config["status"]
    if r4:
        if r4["gateway"] is None:
            result["mac"] = None
        else:
            def arp():
                _, out, err = runner([ARP, "-n", r4["gateway"]])
                return (parse_arp(out + err),)
            mac = attempt("arp", arp)
            if mac:
                result["mac"] = mac[0]
    return result, errors


# --- Episodes and IPv6 state ---------------------------------------------------------------------

class EpisodeTracker:
    """Fed one set of figures per sample, in order:
    {"new": (sent, ok), "nexthop": (sent, ok), "beyond": {target: (sent, ok)}}. IPv6 is not used.
    """

    def __init__(self, window=30.0, new_success_min=0.70, ping_loss_max=0.05, clean=60.0):
        self.window, self.clean = window, clean
        self.new_success_min, self.ping_loss_max = new_success_min, ping_loss_max
        self.history = deque()
        self.active = False
        self.clean_since = self.last_bad = None

    def gap(self):
        self.history.clear()
        self.clean_since = None

    def reasons(self):
        """Why the start condition holds over the samples in the window; empty when it does not."""
        found = []
        new_sent = sum(f["new"][0] for *_, f in self.history)
        new_ok = sum(f["new"][1] for *_, f in self.history)
        if new_sent and new_ok / new_sent < self.new_success_min:
            found.append(f"new connections {new_ok}/{new_sent}")
        pings = {}
        for *_, figures in self.history:
            for label, (sent, ok) in [("next hop", figures["nexthop"]), *figures["beyond"].items()]:
                total = pings.setdefault(label, [0, 0])
                total[0] += sent
                total[1] += ok
        for label, (sent, ok) in pings.items():
            if sent and (sent - ok) / sent > self.ping_loss_max:
                found.append(f"ping {label} {ok}/{sent}")
        return found

    def update(self, start, end, figures):
        """start and end are the sample's bounds in seconds. Returns None, or
        ("start", {"since", "reasons"}) or ("end", {"last_bad"})."""
        self.history.append((start, end, figures))
        while self.history[0][0] < end - self.window - 0.001:
            self.history.popleft()
        has_data = any(sent for sent, _ in
                       [figures["new"], figures["nexthop"], *figures["beyond"].values()])
        full = end - self.history[0][0] >= self.window - 0.001
        reasons = self.reasons()
        if not self.active:
            if full and reasons:
                self.active, self.last_bad, self.clean_since = True, end, None
                return "start", {"since": self.history[0][0], "reasons": reasons}
            return None
        if reasons:
            self.last_bad, self.clean_since = end, None
        elif not has_data:
            self.clean_since = None
        else:
            if self.clean_since is None:
                self.clean_since = start
            if end - self.clean_since >= self.clean - 0.001:
                self.active = False
                return "end", {"last_bad": self.last_bad}
        return None


class Ipv6Tracker:
    """Working when a global probe answers; changes only after IPV6_STREAK samples in a row."""

    def __init__(self, streak=IPV6_STREAK):
        self.streak, self.state, self.run = streak, None, []

    def update(self, sent, ok, ts):
        """Returns (new state, ts of the first sample of the run) on a change, else None."""
        if not sent:
            return None
        seen = "working" if ok else "failing"
        if seen == self.state:
            self.run = []
            return None
        if self.run and self.run[0][0] != seen:
            self.run = []
        self.run.append((seen, ts))
        if len(self.run) < self.streak:
            return None
        since = self.run[0][1]
        self.state, self.run = seen, []
        return seen, since


# --- Storage -------------------------------------------------------------------------------------

class Writer:
    """Appends records to <data dir>/<UTC day of the record>.jsonl (directory 0700, files 0600)."""

    def __init__(self, directory):
        self.directory = directory
        self.day = self.handle = None
        self.last_complaint = 0.0

    def prepare(self):
        existed = os.path.isdir(self.directory)
        os.makedirs(self.directory, mode=0o700, exist_ok=True)
        # Never tighten a directory somebody else made, except our own default one.
        if not existed or os.path.realpath(self.directory) == defaults().data_dir:
            os.chmod(self.directory, 0o700)

    def write(self, record):
        try:
            day = record["ts"][:10]
            if day != self.day or self.handle is None:
                self.close()
                self.prepare()
                path = os.path.join(self.directory, day + ".jsonl")
                fd = os.open(path, os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_NOFOLLOW, 0o600)
                os.fchmod(fd, 0o600)
                size = os.fstat(fd).st_size
                if size and os.pread(fd, 1, size - 1) != b"\n":
                    os.write(fd, b"\n")  # a line cut short by a crash
                self.handle, self.day = os.fdopen(fd, "ab", buffering=0), day
            line = (json.dumps(record, separators=(",", ":")) + "\n").encode()
            while line:
                line = line[self.handle.write(line):]
        except OSError as exc:
            self.close()
            if time.monotonic() - self.last_complaint > ERROR_EVENT_EVERY:
                self.last_complaint = time.monotonic()
                log(f"cannot write data: {exc}")

    def close(self):
        if self.handle is not None:
            try:
                self.handle.close()
            except OSError:
                pass
            self.handle = None


def data_files(directory):
    """(day, name) of the regular files in the data directory whose names are ours, oldest first."""
    found = []
    for name in os.listdir(directory):
        match = DATA_NAME.fullmatch(name)
        if not match:
            continue
        try:
            day = datetime.date.fromisoformat(match.group(1))
            if not stat.S_ISREG(os.lstat(os.path.join(directory, name)).st_mode):
                continue
        except (ValueError, OSError):
            continue
        found.append((day, name))
    return sorted(found)


def compress(directory, name):
    """Gzip a finished day. An existing .gz of that day is kept: gzip members concatenate."""
    source = os.path.join(directory, name)
    target = source + ".gz"
    temporary = target + ".tmp"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as out:
        if os.path.isfile(target):
            with open(target, "rb") as old:
                while block := old.read(1 << 20):
                    out.write(block)
        with open(source, "rb") as raw, gzip.GzipFile(fileobj=out, mode="wb") as packed:
            while block := raw.read(1 << 20):
                packed.write(block)
        out.flush()
        os.fsync(out.fileno())
    os.replace(temporary, target)
    os.remove(source)


def maintain(directory, now, keep_days, keep_bytes):
    """Gzip finished days, then delete by age and by total size. Only DATA_NAME files are deleted;
    the current day's file is never touched."""
    moment = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    # ten minutes' grace after midnight for the last samples of the day before
    current = (moment - datetime.timedelta(minutes=10)).date()
    problem = None
    for day, name in data_files(directory):
        if day < current and name.endswith(".jsonl"):
            try:
                compress(directory, name)
            except OSError as exc:  # a full disk must not stop the deletions below
                problem = exc
    oldest = moment.date() - datetime.timedelta(days=keep_days)
    kept = []
    for day, name in data_files(directory):
        path = os.path.join(directory, name)
        if day < oldest:
            os.remove(path)
        else:
            kept.append((day, path, os.path.getsize(path)))
    total = sum(size for *_, size in kept)
    for day, path, size in kept:
        if total <= keep_bytes or day >= current:
            break
        os.remove(path)
        total -= size
    if problem:
        raise problem


def log(message):
    try:
        print(f"{iso(time.time())} wanmon: {message}", file=sys.stderr, flush=True)
    except OSError:
        pass


# --- Collector -----------------------------------------------------------------------------------

class Probe:
    def __init__(self, layer, target, sent, timeout, sample, proto="icmp", burst=False):
        self.layer, self.target, self.proto, self.burst = layer, target, proto, burst
        self.source = None
        self.sent, self.deadline, self.sample = sent, sent + timeout, sample
        self.sock = self.key = None
        self.txid = None


class Task:
    def __init__(self, interval, offset, action, base):
        self.interval, self.action = interval, action
        self.base, self.count = base + offset, 0
        self.due = self.base

    def advance(self, now):
        """Move to the next slot after now; missed slots are skipped, never sent in a burst."""
        self.count = max(self.count + 1, int((now - self.base) // self.interval) + 1)
        self.due = self.base + self.count * self.interval


class Collector:
    def __init__(self, cfg, writer, runner=run_command):
        self.cfg, self.writer, self.runner = cfg, writer, runner
        self.selector = selectors.DefaultSelector()
        self.ident = os.getpid() & 0xFFFF
        self.seq = random.randrange(0x10000)
        self.pending = {}
        self.samples = {}
        self.errors_seen = {}
        self.stopping = False
        self.link = {}
        self.link_read = False
        self.icmp = {}  # "v4", "v6", "v6global" -> raw socket
        self.v6_source = None
        self.v6_candidates = None
        self.v6_source_failed = False
        self.open_sock = None
        self.open_failed = 0
        self.new_count = self.burst_count = self.v6_count = 0
        self.burst_until = 0.0
        self.pf_last = None
        self.counters_last = None
        self.episode = EpisodeTracker(cfg.episode_window, cfg.new_success_min, cfg.ping_loss_max,
                                      cfg.episode_clean)
        self.ipv6 = Ipv6Tracker()
        self.results = queue.Queue()
        self.jobs = queue.Queue()
        self.busy = set()
        self.maintenance = self.tracer = None
        self.grace = max(cfg.ping_timeout, cfg.dns_timeout, cfg.tcp_timeout) + 0.5
        self.t0 = time.monotonic()

    # -- records

    def event(self, name, **fields):
        self.writer.write({"type": "event", "ts": iso(time.time()), "event": name, **fields})

    def failure(self, where, exc):
        """Record an error, at most once a minute for each place."""
        now = time.monotonic()
        last, held = self.errors_seen.get(where, (None, 0))
        if last is not None and now - last < ERROR_EVENT_EVERY:
            self.errors_seen[where] = (last, held + 1)
            return
        self.errors_seen[where] = (now, 0)
        self.event("error", where=where, error=str(exc)[:500], suppressed=held)
        log(f"{where}: {exc}")

    def guard(self, where, fn, *args):
        try:
            fn(*args)
        except Exception as exc:
            self.failure(where, exc)

    def sample_at(self, moment):
        index = int((moment - self.t0) // self.cfg.sample_interval)
        if index not in self.samples:
            start = self.t0 + index * self.cfg.sample_interval
            self.samples[index] = {"wall": time.time() - (time.monotonic() - start),
                                   "probes": {}, "new": [], "link": None, "pf": None,
                                   "sources": None}
        return index

    def record(self, probe, ok, now, error=None):
        sample = self.samples.get(probe.sample)
        ms = round((now - probe.sent) * 1000, 3) if ok else None
        if sample is not None:
            key = (probe.layer, probe.target if probe.layer == "beyond" else "")
            figures = sample["probes"].setdefault(
                key, {"target": probe.target, "sent": 0, "ok": 0, "ms": [], "errors": {}})
            figures["target"] = probe.target
            if probe.source:
                figures["source"] = probe.source
            figures["sent"] += 1
            if ok:
                figures["ok"] += 1
                figures["ms"].append(ms)
            elif error:
                figures["errors"][error] = figures["errors"].get(error, 0) + 1
            if probe.layer == "new":
                # answered, but so slowly that the first SYN or its answer was lost
                resend = ok and probe.proto == "tcp" and now - probe.sent > self.cfg.resend_after
                sample["new"].append({"proto": probe.proto, "target": probe.target, "ok": ok,
                                      "ms": ms, "resend": resend, "burst": probe.burst,
                                      "error": error})
        if probe.layer == "open":
            self.open_result(ok)
        if probe.layer in ("v6_global", "v6_dns") and not ok:
            self.v6_source_failed = True

    # -- sockets

    def watch(self, sock, events, handler):
        sock.setblocking(False)
        self.selector.register(sock, events, handler)

    def discard(self, sock):
        if sock is None:
            return
        try:
            self.selector.unregister(sock)
        except (KeyError, ValueError):
            pass
        sock.close()

    def finish(self, probe, ok, now, error=None):
        if self.pending.get(probe.key) is not probe:
            return
        del self.pending[probe.key]
        if probe.sock is not None and probe.layer != "open":
            self.discard(probe.sock)
        self.record(probe, ok, now, error)

    def icmp_socket(self, name, source=None):
        sock = self.icmp.get(name)
        if sock is None:
            v6 = name != "v4"
            sock = socket.socket(socket.AF_INET6 if v6 else socket.AF_INET, socket.SOCK_RAW,
                                 socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 262144)
                if source:
                    sock.bind((source, 0, 0, 0))
                self.watch(sock, selectors.EVENT_READ,
                           lambda now, s=sock, n=name: self.read_icmp(n, s, now))
            except OSError:
                sock.close()
                raise
            self.icmp[name] = sock
        return sock

    def drop_icmp(self, name):
        self.discard(self.icmp.pop(name, None))

    def ping(self, layer, target, now, name="v4", source=None, scope=0):
        probe = Probe(layer, target, now, self.cfg.ping_timeout, self.sample_at(now))
        probe.source = source
        if target is None:
            self.record(probe, False, now, "no gateway")
            return
        if name == "v6global" and source is None:
            self.record(probe, False, now, "no global address")
            return
        self.seq = (self.seq + 1) & 0xFFFF
        probe.key = ("icmp", self.seq)
        try:
            sock = self.icmp_socket(name, source)
            address = (target, 0) if name == "v4" else (target.split("%")[0], 0, 0, scope)
            probe.sent = time.monotonic()
            sock.sendto(build_echo(self.ident, self.seq, name != "v4"), address)
        except OSError as exc:
            self.record(probe, False, now, error_name(exc))
            if exc.errno in (errno.EBADF, errno.EADDRNOTAVAIL):
                self.drop_icmp(name)
            return
        self.pending[probe.key] = probe

    def read_icmp(self, name, sock, now):
        for _ in range(256):
            try:
                data, address = sock.recvfrom(4096)
            except BlockingIOError:
                return
            except OSError as exc:
                self.failure("icmp receive", exc)
                self.drop_icmp(name)
                return
            reply = parse_echo_reply(data, name != "v4")
            if reply is None or reply[0] != self.ident:
                continue
            probe = self.pending.get(("icmp", reply[1]))
            if probe is not None and same_address(address[0], probe.target):
                self.finish(probe, True, time.monotonic())

    def udp_socket(self, target, source=None):
        family = socket.AF_INET6 if ":" in target else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        try:
            sock.setblocking(False)
            if source:
                sock.bind((source, 0))
            sock.connect((target, 53))
        except OSError:
            sock.close()
            raise
        return sock

    def new_dns(self, layer, target, now, source=None, burst=False):
        probe = Probe(layer, target, now, self.cfg.dns_timeout, self.sample_at(now), "udp", burst)
        probe.source = source
        try:
            probe.sock = self.udp_socket(target, source)
            probe.key = ("udp", probe.sock.fileno())
            probe.txid = random.randrange(0x10000)
            self.watch(probe.sock, selectors.EVENT_READ, lambda t, p=probe: self.read_dns(p, t))
            probe.sent = time.monotonic()
            probe.sock.send(build_query(probe.txid, self.cfg.dns_name))
        except OSError as exc:
            self.discard(probe.sock)
            self.record(probe, False, now, error_name(exc))
            return
        self.pending[probe.key] = probe

    def read_dns(self, probe, now):
        try:
            data = probe.sock.recv(4096)
        except BlockingIOError:
            return
        except OSError as exc:
            self.finish(probe, False, now, error_name(exc))
            return
        if dns_reply_id(data) == probe.txid:
            self.finish(probe, True, now)

    def new_tcp(self, target, now, burst=False):
        probe = Probe("new", target, now, self.cfg.tcp_timeout, self.sample_at(now), "tcp", burst)
        try:
            probe.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            probe.sock.setblocking(False)
            probe.key = ("tcp", probe.sock.fileno())
            probe.sent = time.monotonic()
            code = probe.sock.connect_ex((target, self.cfg.tcp_port))
            if code not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
                raise OSError(code, os.strerror(code))
            self.watch(probe.sock, selectors.EVENT_WRITE,
                       lambda t, p=probe: self.tcp_done(p, t))
        except OSError as exc:
            self.discard(probe.sock)
            self.record(probe, False, now, error_name(exc))
            return
        self.pending[probe.key] = probe

    def tcp_done(self, probe, now):
        code = probe.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        self.finish(probe, code == 0, now,
                    None if code == 0 else errno.errorcode.get(code, str(code)))

    # -- the reused socket

    def open_probe(self, now):
        target = self.cfg.open_target
        probe = Probe("open", target, now, self.cfg.dns_timeout, self.sample_at(now), "udp")
        try:
            if self.open_sock is None:
                sock = self.udp_socket(target)
                self.watch(sock, selectors.EVENT_READ, lambda t, s=sock: self.read_open(s, t))
                self.open_sock = sock
            probe.txid = random.randrange(0x10000)
            probe.key, probe.sock = ("open", probe.txid), self.open_sock
            probe.sent = time.monotonic()
            self.open_sock.send(build_query(probe.txid, self.cfg.dns_name))
        except OSError as exc:
            self.record(probe, False, now, error_name(exc))
            return
        self.pending[probe.key] = probe

    def read_open(self, sock, now):
        for _ in range(64):
            try:
                data = sock.recv(4096)
            except BlockingIOError:
                return
            except OSError as exc:
                for probe in [p for p in self.pending.values() if p.layer == "open"]:
                    self.finish(probe, False, now, error_name(exc))
                return
            probe = self.pending.get(("open", dns_reply_id(data)))
            if probe is not None:
                self.finish(probe, True, now)

    def open_result(self, ok):
        self.open_failed = 0 if ok else self.open_failed + 1
        if self.open_failed >= self.cfg.open_failures:
            had = self.open_sock is not None
            self.discard(self.open_sock)
            self.open_sock = None
            if had:
                self.event("open_socket_recreated", failures=self.open_failed,
                           target=self.cfg.open_target)
            self.open_failed = 0

    # -- scheduled actions

    def do_nexthop(self, now):
        target = self.cfg.nexthop_target or self.link.get("gw4")
        if target is None and not self.link_read:
            return
        self.ping("nexthop", target, now)

    def do_new(self, now, burst=False):
        targets = split_targets(self.cfg.new_targets)
        count = self.burst_count if burst else self.new_count
        rounds, slot = divmod(count, len(targets) + 1)
        if slot < len(targets):
            self.new_dns("new", targets[slot], now, burst=burst)
        else:
            self.new_tcp(targets[rounds % len(targets)], now, burst=burst)
        if burst:
            self.burst_count += 1
        else:
            self.new_count += 1

    def do_burst(self, now):
        if now < self.burst_until:
            self.do_new(now, burst=True)

    def do_v6(self, now):
        which = self.v6_count % 3
        self.v6_count += 1
        if which == 0:
            gateway = self.cfg.v6_gateway_target or self.link.get("gw6")
            if gateway is None and not self.link_read:
                return
            scope = 0
            if gateway:
                name = gateway.partition("%")[2] or (
                    self.link.get("interface") if gateway.lower().startswith("fe80") else "")
                if name:
                    try:
                        scope = socket.if_nametoindex(name)
                    except OSError as exc:
                        self.failure("ipv6 interface", exc)
            self.ping("v6_gateway", gateway, now, "v6", scope=scope)
        elif which == 1:
            self.ping("v6_global", self.cfg.v6_target, now, "v6global", source=self.v6_source)
        elif self.v6_source is None:
            probe = Probe("v6_dns", self.cfg.v6_dns_target, now, 0, self.sample_at(now), "udp")
            self.record(probe, False, now, "no global address")
        else:
            self.new_dns("v6_dns", self.cfg.v6_dns_target, now, source=self.v6_source)

    def submit(self, name, fn, now):
        """Run a command job on the worker thread; one of each kind at a time."""
        if name not in self.busy:
            self.busy.add(name)
            self.jobs.put((name, self.sample_at(now), fn))

    def do_link(self, now):
        last = self.link.get("interface")
        self.submit("link", lambda: read_link(self.runner, last), now)

    def do_load(self, now):
        def job():
            info = parse_pf_info(checked(self.runner, [PFCTL, "-si"]))
            return info, time.monotonic()
        self.submit("load", job, now)

    def do_sources(self, now):
        addresses = list(self.link.get("addresses") or [])
        if not addresses:
            return

        def job():
            sessions = internet_sessions(checked(self.runner, [PFCTL, "-ss"]), addresses)
            return {"total": len(sessions),
                    "top": source_counts(sessions, addresses, self.cfg.sources_top)}
        self.submit("sources", job, now)

    def do_breakdown(self, now):
        addresses = list(self.link.get("addresses") or [])
        if not self.episode.active or not addresses:
            return
        cfg = self.cfg

        def job():
            text = checked(self.runner, [PFCTL, "-ss", "-v"])
            return breakdown(internet_sessions(text, addresses), addresses, cfg.breakdown_age,
                             cfg.breakdown_top, cfg.sources_top)
        self.submit("breakdown", job, now)

    def do_v6_source(self, now):
        if self.v6_source is not None and not self.v6_source_failed:
            return
        self.submit("v6_source",
                    lambda: parse_global6(checked(self.runner, [IFCONFIG, "-a"])), now)

    def do_maintenance(self, now):
        if self.maintenance is not None and self.maintenance.is_alive():
            return

        def job():
            try:
                maintain(self.cfg.data_dir, time.time(), self.cfg.keep_days, self.cfg.keep_bytes)
            except Exception as exc:
                self.results.put(("maintenance", None, None, exc))
        self.maintenance = threading.Thread(target=job, daemon=True)
        self.maintenance.start()

    def traceroute(self):
        if self.tracer is not None and self.tracer.is_alive():
            return
        argv = [TRACEROUTE, "-n", "-q", "1", "-w", "2", "-m", "8", TRACEROUTE_TARGET]

        def job():
            try:
                code, out, err = self.runner(argv, 30.0)
                self.results.put(("traceroute", None, (code, out, err), None))
            except Exception as exc:
                self.results.put(("traceroute", None, None, exc))
        self.tracer = threading.Thread(target=job, daemon=True)
        self.tracer.start()

    def work(self):
        while True:
            name, index, fn = self.jobs.get()
            try:
                self.results.put((name, index, fn(), None))
            except Exception as exc:
                self.results.put((name, index, None, exc))

    # -- job results

    def take_results(self):
        while True:
            try:
                name, index, value, error = self.results.get_nowait()
            except queue.Empty:
                return
            self.busy.discard(name)
            if name == "link":
                self.link_read = True
            if error is not None:
                self.failure(name, error)
                continue
            self.guard(name, getattr(self, "got_" + name), index, value)

    def got_link(self, index, value):
        result, errors = value
        for text in errors:
            self.failure("link " + text.split(":")[0], text)
        for field in ("interface", "gw4", "gw6", "mac", "addresses", "status"):
            if field not in result:
                continue
            if field in self.link and self.link[field] != result[field]:
                self.event("link_change", field=field, old=self.link[field], new=result[field])
                if field == "interface":
                    self.counters_last = None
            elif field not in self.link:
                self.event("link_seen", field=field, value=result[field])
            self.link[field] = result[field]
        data = {k: result[k] for k in
                ("interface", "gw4", "gw6", "mac", "addresses", "status", "counters") if k in result}
        counters = result.get("counters")
        if counters:
            if self.counters_last:
                data["delta"] = {k: v - self.counters_last[k] for k, v in counters.items()
                                 if v is not None and self.counters_last.get(k) is not None}
            self.counters_last = counters
        if index in self.samples:
            self.samples[index]["link"] = data

    def got_load(self, index, value):
        info, taken = value
        info["new_per_s"] = None
        if self.pf_last:
            inserts, before = self.pf_last
            if info["inserts"] >= inserts and taken > before:
                info["new_per_s"] = round((info["inserts"] - inserts) / (taken - before), 2)
        self.pf_last = (info["inserts"], taken)
        if index in self.samples:
            self.samples[index]["pf"] = info

    def got_sources(self, index, value):
        if index in self.samples:
            self.samples[index]["sources"] = value

    def got_breakdown(self, index, value):
        self.event("episode_breakdown", **value)

    def got_traceroute(self, index, value):
        code, out, err = value
        self.event("traceroute", target=TRACEROUTE_TARGET, exit=code,
                   lines=out.splitlines()[:20], error=err.strip()[:300] if code else "")

    def got_v6_source(self, index, candidates):
        previous = self.v6_source
        if candidates != self.v6_candidates:
            self.event("ipv6_sources", old=self.v6_candidates, new=candidates)
            self.v6_candidates = candidates
        if not candidates:
            chosen = None
        elif previous in candidates:
            # it failed: try the next address, if there is another
            chosen = candidates[(candidates.index(previous) + 1) % len(candidates)]
        else:
            chosen = candidates[0]
        self.v6_source_failed = False
        if chosen != previous:
            self.v6_source = chosen  # each sample names the one it used
            self.drop_icmp("v6global")

    # -- samples

    def emit(self, index, partial=False):
        sample = self.samples.pop(index)
        if not (sample["probes"] or sample["link"] or sample["pf"] or sample["sources"]):
            return
        empty = {"sent": 0, "ok": 0, "ms": [], "errors": {}}
        probes = {name: sample["probes"].get((name, ""), dict(empty))
                  for name in ("nexthop", "open", "new", "v6_gateway", "v6_global", "v6_dns")}
        probes["beyond"] = {target: figures for (layer, target), figures
                            in sample["probes"].items() if layer == "beyond"}
        probes["new"] = {**probes["new"], "detail": sample["new"],
                         "resend": sum(d["resend"] for d in sample["new"])}
        probes["new"].pop("target", None)
        record = {"type": "sample", "ts": iso(sample["wall"]), "dur": self.cfg.sample_interval,
                  "episode": self.episode.active, "probes": probes, "link": sample["link"],
                  "pf": sample["pf"], "sources": sample["sources"]}
        if partial:
            record["partial"] = True
        self.writer.write(record)
        if not partial:
            self.judge(index, sample["wall"], probes)

    def judge(self, index, wall, probes):
        def pair(figures):
            return figures["sent"], figures["ok"]
        size = self.cfg.sample_interval
        start, end = index * size, (index + 1) * size
        outcome = self.episode.update(start, end, {
            "new": pair(probes["new"]), "nexthop": pair(probes["nexthop"]),
            "beyond": {t: pair(f) for t, f in probes["beyond"].items()}})
        if outcome:
            kind, info = outcome
            if kind == "start":
                now = time.monotonic()
                self.event("episode_start", since=iso(wall - (start - info["since"])),
                           reasons=info["reasons"])
                self.burst_until = now + self.cfg.burst_seconds
                self.burst_count = 0
                self.guard("traceroute", self.traceroute)
                self.guard("breakdown", self.do_breakdown, now)
            else:
                self.burst_until = 0.0
                self.event("episode_end", last_bad=iso(wall - (start - info["last_bad"])))
        sent = probes["v6_global"]["sent"] + probes["v6_dns"]["sent"]
        ok = probes["v6_global"]["ok"] + probes["v6_dns"]["ok"]
        change = self.ipv6.update(sent, ok, iso(wall))
        if change:
            self.event("ipv6", state=change[0], since=change[1],
                       gateway_ping_ok=probes["v6_gateway"]["ok"],
                       gateway_ping_sent=probes["v6_gateway"]["sent"])

    # -- the loop

    def tasks(self):
        cfg, t0 = self.cfg, self.t0
        size = cfg.sample_interval
        round_size = len(split_targets(cfg.new_targets)) + 1
        table = (
            ("link", cfg.link_interval, 0.05, self.do_link),
            ("load", cfg.load_interval, 0.1, self.do_load),
            ("v6 source", cfg.v6_interval, 0.2, self.do_v6_source),
            # the first one waits for our address
            ("sources", cfg.sources_interval, 1.0, self.do_sources),
            ("next hop", cfg.nexthop_interval, 0.5, self.do_nexthop),
            ("beyond 1", cfg.beyond_interval, 0.65,
             lambda now: self.ping("beyond", cfg.beyond1_target, now)),
            ("beyond 2", cfg.beyond_interval, 0.8,
             lambda now: self.ping("beyond", cfg.beyond2_target, now)),
            ("open", cfg.open_interval, 1.1, self.open_probe),
            ("new", cfg.new_interval / round_size, 1.3, self.do_new),
            ("v6", cfg.v6_interval / 3, 1.7, self.do_v6),
            ("burst", size / max(cfg.burst_probes, 1), 0.25,
             self.do_burst if cfg.burst_probes > 0 else lambda now: None),
            ("breakdown", size, 0.4, self.do_breakdown),
            ("maintenance", 3600.0, 2.0, self.do_maintenance),
        )
        return [(name, Task(interval, offset, action, t0))
                for name, interval, offset, action in table]

    def gap(self, lag, clock_step, tasks):
        self.event("gap", lag_s=round(lag, 3), clock_step_s=round(clock_step, 3))
        # replies to what is still in flight cannot be timed: neither lost nor answered
        for probe in list(self.pending.values()):
            del self.pending[probe.key]
            if probe.layer != "open":
                self.discard(probe.sock)
        self.episode.gap()
        now = time.monotonic()
        for _, task in tasks:
            if task.due < now:
                task.advance(now)

    def step(self, tasks, scheduling):
        now = time.monotonic()
        if scheduling:
            for name, task in tasks:
                if now >= task.due:
                    task.advance(now)
                    self.guard(name, task.action, time.monotonic())
        self.take_results()
        now = time.monotonic()
        deadlines = [now + 0.5]
        deadlines += [task.due for _, task in tasks] if scheduling else []
        deadlines += [p.deadline for p in self.pending.values()]
        return max(0.0, min(deadlines) - now)

    def run(self):
        os.umask(0o077)
        try:
            self.writer.prepare()
        except OSError as exc:
            log(f"cannot prepare the data directory: {exc}")
        threading.Thread(target=self.work, daemon=True).start()
        self.t0 = time.monotonic()
        tasks = self.tasks()
        self.event("start", pid=os.getpid(),
                   settings={name: getattr(self.cfg, name) for name, _, _ in SETTINGS})
        log(f"started, data in {self.cfg.data_dir}")
        last_mono, last_wall = time.monotonic(), time.time()
        while not self.stopping:
            elapsed = time.monotonic() - self.t0
            scheduling = not (self.cfg.duration and elapsed >= self.cfg.duration)
            if not scheduling and not self.pending:
                break
            try:
                timeout = self.step(tasks, scheduling)
                ready = self.selector.select(timeout)
                mono, wall = time.monotonic(), time.time()
                lag = mono - last_mono - timeout
                clock_step = (wall - last_wall) - (mono - last_mono)
                last_mono, last_wall = mono, wall
                if lag > LOOP_LAG_LIMIT or abs(clock_step) > LOOP_LAG_LIMIT:
                    self.gap(max(lag, 0.0), clock_step, tasks)
                    continue
                for key, _ in ready:
                    # a handler earlier in this batch may have closed this socket
                    if self.selector.get_map().get(key.fd) is key:
                        self.guard("receive", key.data, time.monotonic())
                now = time.monotonic()
                for probe in [p for p in self.pending.values() if now >= p.deadline]:
                    self.guard("timeout", self.finish, probe, False, now, "timeout")
                for index in sorted(self.samples):
                    end = self.t0 + (index + 1) * self.cfg.sample_interval
                    if now < end + self.grace:
                        break
                    self.guard("sample", self.emit, index)
            except Exception as exc:
                self.failure("loop", exc)
                time.sleep(0.2)
        self.shutdown()

    def shutdown(self):
        self.take_results()
        for index in sorted(self.samples):
            end = (index + 1) * self.cfg.sample_interval
            complete = not self.stopping and self.cfg.duration >= end
            self.guard("sample", self.emit, index, not complete)
        for thread in (self.tracer, self.maintenance):
            if thread is not None:
                thread.join(2.0 if self.stopping else 20.0)
        self.take_results()
        self.event("stop", reason="signal" if self.stopping else "duration")
        for probe in list(self.pending.values()):
            if probe.layer != "open":
                self.discard(probe.sock)
        self.pending.clear()
        self.discard(self.open_sock)
        for name in list(self.icmp):
            self.drop_icmp(name)
        self.selector.close()
        self.writer.close()
        log("stopped")


def main(argv=None):
    cfg = parse_args(argv)
    collector = Collector(cfg, Writer(cfg.data_dir))

    def stop(*_):
        collector.stopping = True
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    collector.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
