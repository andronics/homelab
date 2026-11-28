# wanmon

A monitor for a firewall's internet connection. It runs on the OPNsense firewall itself, tests the
path to the next hop and beyond all the time, and writes data you can analyse afterwards. It was
built to find out why *new* connections get lost while other things keep working. It sends no alert
or notification of any kind.

| File | What it is |
|---|---|
| `wanmon.py` | The collector; runs as root on the firewall |
| `wanmon-report.py` | Reads the data and prints the report; imports `wanmon.py` from the same folder |
| `99-wanmon` | The OPNsense start hook |
| `tests/` | `python3 -m unittest discover -s fw/wanmon/tests -v` |

Python 3 standard library only.

## What each layer answers

| Layer | How often | The question it answers |
|---|---|---|
| link | 10 s | Does the internet interface count errors or drops? Did the gateway, its MAC address, our address, the interface or the link status change? |
| next hop | 1 /s | Does the IPv4 default gateway answer a ping? |
| beyond | 1 /s each | Do 1.1.1.1 and 8.8.8.8 answer a ping, past the gateway? |
| open | 5 s | Does a flow that already exists still carry traffic? (A DNS query on one reused UDP socket; the socket is replaced only after six failures in a row, and that is recorded.) |
| new | 10 s | Can a *new* connection be made? (A DNS query from a new source port to each of 1.1.1.1, 8.8.8.8 and 9.9.9.9, and one TCP connect to port 443 of one of them in turn. A connect slower than 0.9 s counts as a resend.) |
| IPv6 | 10 s | Do the IPv6 gateway and a global address answer a ping, and does a new DNS query over IPv6? Global probes are sent from a global address found on any interface. |
| load | 10 s | How many states does pf hold, how many are inserted a second, and do its error counters move? |
| sessions | 60 s | How many internet sessions are there, and which home sources hold the most? |

All rates, targets and limits are in the `SETTINGS` block at the top of `wanmon.py`, and each has a
command-line option (`wanmon.py --help`).

Pings with one identifier share one pf state per target, so they behave like a connection that
already exists, not like a new one.

Every probe starts on the firewall. A fault that hits only the devices behind it will not fail a
probe; look at the sessions per source and pf's counters in the data.

## Episodes

An episode starts when, over the last 30 s, new-connection success is under 70 %, or ping loss to
the next hop or to either target beyond it is over 5 % (two lost pings in 30). At the start the
collector runs one traceroute and, for the first 60 s only, sends 20 extra new connections every
10 s; after that it returns to the normal rate, so the monitor cannot keep feeding a session-limit
fault. While the episode lasts it records, every 10 s, the sessions opened in the last 2 minutes per
home source and destination port. It ends after 60 s in which the start condition does not hold.
IPv6 loss never starts an episode; IPv6 going from failing to working, or back, is an event.

## Reading the report

The conclusion for an episode is drawn from the loss over the time it was bad. A ping layer is
failing above 5 % loss; open, new and IPv6 are failing under 70 % success. "Beyond failing" means
both targets.

| Next hop | Beyond | Open | New | Conclusion |
|---|---|---|---|---|
| failing | failing | failing | failing | link, ONT or the provider's first device |
| fine | failing | failing | failing | provider beyond the gateway |
| fine | fine | fine | failing | new connections refused (session limit or the provider's address translation) |
| fine | fine | fine | fine, only IPv6 failing | IPv6 only (shown under "IPv6 changes") |
| records are missing | | | | monitor or firewall stalled |
| anything else | | | | mixed, with the figures |

The report also shows loss per hour with the next-hop round-trip median and 95th percentile,
new-connection success against the number of internet sessions and of new states a second, the gaps
and the IPv6 changes.

## Install

From a checkout of this repository, with `<firewall>` standing for the firewall's SSH name. Root's
shell there is csh; the commands below work in it as written.

```sh
ssh root@<firewall> mkdir -p /usr/local/libexec/wanmon
scp fw/wanmon/wanmon.py fw/wanmon/wanmon-report.py root@<firewall>:/usr/local/libexec/wanmon/
scp fw/wanmon/99-wanmon root@<firewall>:/usr/local/etc/rc.syshook.d/start/99-wanmon
ssh root@<firewall> chmod 755 /usr/local/etc/rc.syshook.d/start/99-wanmon
```

A test run first, which stops by itself and keeps its data apart:

```sh
ssh root@<firewall> /usr/local/bin/python3 /usr/local/libexec/wanmon/wanmon.py --data-dir /tmp/wanmon-test --duration 120
```

To rehearse an episode, add `--nexthop-target 192.0.2.1` (an address that never answers).

## Start, check, stop

Start (it also starts at every boot):

```sh
/usr/local/etc/rc.syshook.d/start/99-wanmon
```

Check that it runs, read its log and look at the data:

```sh
pgrep -l -L -F /var/run/wanmon-supervisor.pid
tail /var/log/wanmon.log
ls -l /var/db/wanmon
```

Stop. Signal the supervisor, not the collector, which would only be restarted:

```sh
pgrep -l -L -F /var/run/wanmon-supervisor.pid
kill `cat /var/run/wanmon-supervisor.pid`
```

To update, stop it, copy the files again and start it.

## Remove

Stop it first, then:

```sh
rm /usr/local/etc/rc.syshook.d/start/99-wanmon
rm -r /usr/local/libexec/wanmon
rm /var/log/wanmon.log
```

The data stays. To delete it as well:

```sh
rm -r /var/db/wanmon
```

## Run the report

On the firewall:

```sh
/usr/local/bin/python3 /usr/local/libexec/wanmon/wanmon-report.py --since 2030-01-31T06:00 --until 2030-01-31T12:00
```

Or copy the data and run it on another machine. Give files or directories, plain or gzipped:

```sh
scp -r root@<firewall>:/var/db/wanmon ./wanmon-data
python3 fw/wanmon/wanmon-report.py ./wanmon-data --since 2030-01-31
```

Times are UTC. The data holds home addresses and MAC addresses: keep it out of this repository,
which is public.

## Data

`/var/db/wanmon` (directory 0700, files 0600), one file per UTC day, `YYYY-MM-DD.jsonl`, with one
JSON object per line: a `sample` every 10 s and an `event` when something happens (`start`, `stop`,
`link_seen`, `link_change`, `episode_start`, `episode_breakdown`, `traceroute`, `episode_end`,
`ipv6`, `ipv6_sources`, `open_socket_recreated`, `gap`, `error`). A sample appears a few seconds
after its 10 s end, once every probe in it has answered or timed out. Expect about 2 kB a sample,
some 20 MB a day before compression. Finished days are gzipped.
Files older than 90 days are deleted, and the oldest first beyond 1 GiB in total; only files with
those names are ever deleted.

## After a reboot or an OPNsense upgrade

An upgrade can replace system files or change the Python version. Check all of these:

```sh
ls -l /usr/local/etc/rc.syshook.d/start/99-wanmon /usr/local/libexec/wanmon
/usr/local/bin/python3 --version
pgrep -l -L -F /var/run/wanmon-supervisor.pid
tail /var/log/wanmon.log
tail -n 3 /var/db/wanmon/`date -u +%Y-%m-%d`.jsonl
```

The hook is present and executable, the collector runs, and the last line is under a minute old. If
the files are gone, install again.

## Cost

About 30 test connections a minute (24 over IPv4, 6 DNS queries over IPv6), about 3 pings a second,
one DNS query every 5 s on the reused socket, and a few read-only commands every 10 s. An episode
adds, once, a traceroute and up to 120 connections in its first minute.
