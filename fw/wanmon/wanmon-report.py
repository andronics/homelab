#!/usr/local/bin/python3
"""Report on wanmon's data files: per hour, per episode, against load, gaps and IPv6 changes."""

import argparse
import datetime
import gzip
import hashlib
import json
import math
import os
import statistics
import sys
from collections import Counter, deque

import wanmon

# A layer is failing when it breaks the collector's own episode limits; the reused socket and IPv6
# use the same limit as new connections.
LIMITS = wanmon.defaults()
SESSION_BUCKETS = (0, 250, 500, 1000, 2000, 4000, 8000, 16000)
RATE_BUCKETS = (0, 10, 25, 50, 100, 200, 400, 800)

LINK = "link, ONT or the provider's first device"
PROVIDER = "provider beyond the gateway"
REFUSED = "new connections refused (session limit or the provider's address translation)"
V6_ONLY = "IPv6 only"
STALLED = "monitor or firewall stalled"
MIXED = "mixed"


def conclude(figures, missing=False):
    """figures: {"nexthop": (sent, ok), "beyond": {target: (sent, ok)}, "open": (sent, ok),
    "new": (sent, ok), "v6": (sent, ok)}. A layer with nothing sent is neither fine nor failing."""
    if missing:
        return STALLED

    def state(pair, ping=False):
        sent, ok = pair
        if not sent:
            return None
        if ping:
            return "failing" if (sent - ok) / sent > LIMITS.ping_loss_max else "fine"
        return "failing" if ok / sent < LIMITS.new_success_min else "fine"

    nexthop = state(figures.get("nexthop", (0, 0)), ping=True)
    beyond = [state(p, ping=True) for p in figures.get("beyond", {}).values()]
    beyond_failing = bool(beyond) and all(s == "failing" for s in beyond)
    beyond_fine = bool(beyond) and all(s == "fine" for s in beyond)
    opened = state(figures.get("open", (0, 0)))
    new = state(figures.get("new", (0, 0)))
    v6 = state(figures.get("v6", (0, 0)))

    if beyond_failing and opened == new == "failing":
        if nexthop == "failing":
            return LINK
        if nexthop == "fine":
            return PROVIDER
    if nexthop == "fine" and beyond_fine and opened == "fine":
        if new == "failing":
            return REFUSED
        if new == "fine" and v6 == "failing":
            return V6_ONLY
    return MIXED


# --- Reading -------------------------------------------------------------------------------------

def parse_time(text):
    moment = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.timezone.utc)
    return moment.timestamp()


def input_files(paths, data_dir):
    if not paths:
        paths = [data_dir]
    files = []
    for path in paths:
        if os.path.isdir(path):
            files += [os.path.join(path, name) for _, name in wanmon.data_files(path)]
        else:
            files.append(path)
    return files


def outside(path, since, until):
    """True when a file's name says it holds only a day outside the range."""
    match = wanmon.DATA_NAME.fullmatch(os.path.basename(path))
    if not match:
        return False
    try:
        start = parse_time(match.group(1))
    except ValueError:
        return False
    return ((since is not None and start + 86400 <= since) or
            (until is not None and start >= until))


def slim(record):
    """Drop what the report never reads, so that months of samples fit in memory."""
    if record["type"] == "sample":
        record.pop("link", None)
        for name, figures in record["probes"].items():
            if name == "beyond":
                for each in figures.values():
                    each.pop("ms", None)
                    each.pop("errors", None)
                continue
            if name != "nexthop":
                figures.pop("ms", None)
            figures.pop("errors", None)
            figures.pop("detail", None)
    return record


def load(files, since=None, until=None):
    """(records in time order, unreadable lines). Exact repeats are read once."""
    records, bad, seen = [], 0, set()
    for path in files:
        if outside(path, since, until):
            continue
        opener = gzip.open if path.endswith(".gz") else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    line = line.strip()
                    digest = hashlib.sha1(line.encode()).digest()
                    if not line or digest in seen:
                        continue
                    seen.add(digest)
                    try:
                        record = json.loads(line)
                        record["_t"] = parse_time(record["ts"])
                        slim(record)
                    except (ValueError, KeyError, TypeError, AttributeError):
                        bad += 1
                        continue
                    if since is not None and record["_t"] < since:
                        continue
                    if until is not None and record["_t"] >= until:
                        continue
                    records.append(record)
        except (OSError, EOFError) as exc:
            print(f"cannot read all of {path}: {exc}", file=sys.stderr)
            bad += 1
    records.sort(key=lambda r: r["_t"])
    return records, bad


# --- Figures -------------------------------------------------------------------------------------

def totals(samples):
    """Sent and answered per layer over these samples, in the shape conclude() takes."""
    out = {name: [0, 0] for name in
           ("nexthop", "open", "new", "v6", "v6_gateway", "v6_global", "v6_dns")}
    beyond = {}

    def add(into, figures):
        into[0] += figures.get("sent", 0)
        into[1] += figures.get("ok", 0)

    for sample in samples:
        probes = sample["probes"]
        for name in ("nexthop", "open", "new", "v6_gateway", "v6_global", "v6_dns"):
            add(out[name], probes.get(name, {}))
        for name in ("v6_global", "v6_dns"):
            add(out["v6"], probes.get(name, {}))
        for target, figures in probes.get("beyond", {}).items():
            add(beyond.setdefault(target, [0, 0]), figures)
    result = {k: tuple(v) for k, v in out.items()}
    result["beyond"] = {k: tuple(v) for k, v in beyond.items()}
    return result


def loss(pair):
    sent, ok = pair
    return 100.0 * (sent - ok) / sent if sent else None


def percent(value):
    return "-" if value is None else f"{value:.1f}"


def number(value):
    return "-" if value is None else f"{value:.1f}"


def percentile(values, share):
    """Nearest rank."""
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(share * len(ordered)) - 1)]


def table(header, rows):
    widths = [max(len(str(row[i])) for row in [header, *rows]) for i in range(len(header))]
    return ["  ".join(str(cell).rjust(width) for cell, width in zip(row, widths))
            for row in [header, *rows]]


def hourly(samples):
    hours = {}
    for sample in samples:
        hours.setdefault(sample["ts"][:13], []).append(sample)
    targets = sorted({t for s in samples for t in s["probes"].get("beyond", {})})
    header = ["hour (UTC)", "samples", "nexthop%", "nh med ms", "nh p95 ms",
              *[f"{t}%" for t in targets], "open%", "new%", "resends", "v6gw%", "v6ping%",
              "v6dns%"]
    rows = []
    for hour, group in sorted(hours.items()):
        figures = totals(group)
        times = [ms for s in group for ms in s["probes"].get("nexthop", {}).get("ms", [])]
        rows.append([
            hour.replace("T", " ") + ":00", len(group), percent(loss(figures["nexthop"])),
            number(statistics.median(times) if times else None), number(percentile(times, 0.95)),
            *[percent(loss(figures["beyond"].get(t, (0, 0)))) for t in targets],
            percent(loss(figures["open"])), percent(loss(figures["new"])),
            sum(s["probes"].get("new", {}).get("resend", 0) for s in group),
            percent(loss(figures["v6_gateway"])), percent(loss(figures["v6_global"])),
            percent(loss(figures["v6_dns"]))])
    return table(header, rows)


def find_gaps(samples):
    """(from, to) wherever sample records are missing."""
    found = []
    for before, after in zip(samples, samples[1:]):
        size = before.get("dur", LIMITS.sample_interval)
        if after["_t"] - before["_t"] > 1.5 * size:
            found.append((before["_t"] + size, after["_t"]))
    return found


def worst(samples, window):
    """The worst loss per layer over any `window` seconds of these samples."""
    result, recent = {}, deque()
    for last in samples:
        recent.append(last)
        floor = last["_t"] + last.get("dur", LIMITS.sample_interval) - window - 1.0
        while recent[0]["_t"] < floor:
            recent.popleft()
        figures = totals(recent)
        layers = [("next hop", figures["nexthop"]), *figures["beyond"].items(),
                  ("open", figures["open"]), ("new", figures["new"]), ("IPv6", figures["v6"])]
        for name, pair in layers:
            value = loss(pair)
            if value is not None:
                result[name] = max(value, result.get(name, 0.0))
    return result


def top_source(breakdowns, samples):
    best = None
    for event in breakdowns:
        for source, count in event.get("sources", [])[:1]:
            if best is None or count > best[1]:
                best = (source, count)
    if best:
        source, count = best
        ports = Counter()
        for event in breakdowns:
            for row in event.get("top", []):
                if row["source"] == source:
                    ports[row["dport"]] = max(ports[row["dport"]], row["count"])
        listed = ", ".join(f"port {p}: {n}" for p, n in ports.most_common(3))
        return f"{source}, {count} sessions opened in 2 minutes" + (f" ({listed})" if listed else "")
    for sample in samples:
        for source, count in (sample.get("sources") or {}).get("top", [])[:1]:
            if best is None or count > best[1]:
                best = (source, count)
    return f"{best[0]}, {best[1]} internet sessions" if best else "unknown"


def episodes(records):
    samples = [r for r in records if r["type"] == "sample"]
    events = [r for r in records if r["type"] == "event"]
    gaps = find_gaps(samples)
    found = []
    for index, event in enumerate(events):
        if event.get("event") != "episode_start":
            continue
        since = parse_time(event.get("since", event["ts"]))
        ending, limit, restarted = None, None, False
        for later in events[index + 1:]:
            if later.get("event") == "episode_end":
                ending = later
                limit = later["_t"]
                break
            if later.get("event") in ("start", "episode_start"):
                limit, restarted = later["_t"], True
                break
        span_end = parse_time(ending["last_bad"]) if ending else (limit or float("inf"))
        # half a sample of slack: sample times carry milliseconds
        inside = [s for s in samples if since - 1.0 <= s["_t"] < span_end - 1.0]
        figures = totals(inside)
        stalls = [e for e in events
                  if e.get("event") == "gap" and since <= e["_t"] <= min(span_end, 1e12) + 1.0]
        missing = (not inside or bool(stalls) or
                   any(a < span_end - 1.0 and b > since + 1.0 for a, b in gaps))
        if inside:
            size = inside[-1].get("dur", LIMITS.sample_interval)
            covered = inside[-1]["_t"] + size
        else:
            covered = since
        breakdowns = [e for e in events[index + 1:] if e.get("event") == "episode_breakdown"
                      and (limit is None or e["_t"] <= limit)]
        conclusion = conclude(figures, missing)
        if conclusion == V6_ONLY:  # IPv6 never starts an episode, so IPv4 was bad at some point
            conclusion = MIXED
        found.append({
            "start": since, "end": ending["_t"] if ending else None,
            "last_bad": span_end if ending else covered, "restarted": restarted and not ending,
            "reasons": event.get("reasons", []), "figures": figures,
            "worst": worst(inside, LIMITS.episode_window),
            "source": top_source(breakdowns, inside),
            "conclusion": conclusion})
    return found


def describe(figures):
    parts = [("next hop", figures["nexthop"]), *figures["beyond"].items(),
             ("open", figures["open"]), ("new", figures["new"]), ("IPv6", figures["v6"])]
    return ", ".join(f"{name} {percent(loss(pair))}%" for name, pair in parts)


def buckets(samples, edges, value_of):
    totals_by = {}
    for sample in samples:
        value = value_of(sample)
        figures = sample["probes"].get("new", {})
        if value is None or not figures.get("sent"):
            continue
        edge = max((e for e in edges if e <= value), default=edges[0])
        entry = totals_by.setdefault(edge, [0, 0, 0])
        entry[0] += 1
        entry[1] += figures["sent"]
        entry[2] += figures["ok"]
    rows = []
    for edge, (count, sent, ok) in sorted(totals_by.items()):
        position = edges.index(edge)
        label = (f"{edge}-{edges[position + 1] - 1}" if position + 1 < len(edges)
                 else f"{edge}+")
        rows.append([label, count, sent, ok, f"{100.0 * ok / sent:.1f}"])
    return rows


def with_sessions(samples, max_age=None):
    """Sessions are counted less often than samples are taken: carry the last count forward."""
    max_age = max_age or 1.5 * LIMITS.sources_interval
    last = None
    counts = {}
    for sample in samples:
        if sample.get("sources"):
            last = (sample["_t"], sample["sources"]["total"])
        if last and sample["_t"] - last[0] <= max_age:
            counts[id(sample)] = last[1]
    return counts


def ipv6_changes(records):
    samples = [r for r in records if r["type"] == "sample"]
    changes = [r for r in records if r["type"] == "event" and r.get("event") == "ipv6"]
    lines = []
    for index, change in enumerate(changes):
        since = parse_time(change.get("since", change["ts"]))
        line = f"{stamp(since)}  IPv6 {change['state']}"
        if change["state"] == "failing":
            until = (parse_time(changes[index + 1].get("since", changes[index + 1]["ts"]))
                     if index + 1 < len(changes) else float("inf"))
            figures = totals([s for s in samples if since - 1.0 <= s["_t"] < until - 1.0])
            line += (f"  gateway ping loss {percent(loss(figures['v6_gateway']))}%, "
                     f"conclusion: {conclude(figures)}")
        lines.append(line)
    return lines


def stamp(epoch):
    return datetime.datetime.fromtimestamp(epoch, datetime.timezone.utc).strftime(
        "%Y-%m-%d %H:%M:%S")


def report(records, bad=0):
    samples = [r for r in records if r["type"] == "sample"]
    if not samples:
        return "No samples in this range."
    out = [f"{len(samples)} samples, {stamp(samples[0]['_t'])} to {stamp(samples[-1]['_t'])} UTC"
           + (f"; {bad} unreadable lines" if bad else ""),
           "", "Per hour (loss %)", *hourly(samples), "", "Episodes (UTC)"]
    found = episodes(records)
    for count, episode in enumerate(found, 1):
        if episode["end"] is not None:
            ending = f"ended {stamp(episode['end'])}, last bad {stamp(episode['last_bad'])}"
        elif episode["restarted"]:
            ending = (f"no end recorded (the collector restarted); data to "
                      f"{stamp(episode['last_bad'])}")
        else:
            ending = f"no end recorded; data to {stamp(episode['last_bad'])}"
        shown = ", ".join(f"{name} {value:.1f}%" for name, value in episode["worst"].items())
        out += [f"{count}. start {stamp(episode['start'])}, {ending}",
                f"   started by: {'; '.join(episode['reasons']) or 'unknown'}",
                f"   worst 30 s loss: {shown or '-'}",
                f"   loss while bad: {describe(episode['figures'])}",
                f"   top home source: {episode['source']}",
                f"   conclusion: {episode['conclusion']}"
                + (f": {describe(episode['figures'])}" if episode["conclusion"] == MIXED else "")]
    if not found:
        out.append("none")
    sessions = with_sessions(samples)
    header = ["samples", "sent", "answered", "success%"]
    for title, edges, value_of in (
            ("internet sessions", SESSION_BUCKETS, lambda s: sessions.get(id(s))),
            ("new states per second", RATE_BUCKETS,
             lambda s: (s.get("pf") or {}).get("new_per_s"))):
        rows = buckets(samples, edges, value_of)
        out += ["", f"New-connection success by {title}",
                *(table([title, *header], rows) if rows else ["no data"])]
    out += ["", "Gaps"]
    gap_lines = []
    events = [r for r in records if r["type"] == "event"]
    for first, second in find_gaps(samples):
        note = ("; the collector started in it" if any(
            e.get("event") == "start" and first - 1 <= e["_t"] <= second + 1 for e in events)
            else "")
        gap_lines.append((first, f"{stamp(first)}  no records for {second - first:.0f} s: "
                                 f"{STALLED}{note}"))
    for event in events:
        if event.get("event") == "gap":
            gap_lines.append((event["_t"], f"{stamp(event['_t'])}  collector loop lagged "
                                           f"{event.get('lag_s')} s, clock step "
                                           f"{event.get('clock_step_s')} s: {STALLED}"))
    out += [line for _, line in sorted(gap_lines)] or ["none"]
    out += ["", "IPv6 changes", *(ipv6_changes(records) or ["none"])]
    return "\n".join(out)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("files", nargs="*", help="data files or directories (plain or gzipped)")
    parser.add_argument("--data-dir", default=LIMITS.data_dir,
                        help="read this directory when no files are given (default: %(default)s)")
    parser.add_argument("--since", type=parse_time, help="UTC date or time, e.g. 2030-01-31T12:00")
    parser.add_argument("--until", type=parse_time, help="UTC date or time (excluded)")
    args = parser.parse_args(argv)
    try:
        files = input_files(args.files, args.data_dir)
    except OSError as exc:
        print(f"cannot list the data: {exc}", file=sys.stderr)
        return 1
    records, bad = load(files, args.since, args.until)
    print(report(records, bad))
    return 0 if records else 1


if __name__ == "__main__":
    sys.exit(main())
