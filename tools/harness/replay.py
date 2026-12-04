"""Replay user-supplied connection logs against a configuration, locally.

Accepted inputs (detected by extension / content):
  * Shadowrocket SQLite export (.db/.sqlite) with table `logging(url, ua, result, type, created)`.
    `type` is the observed policy; rows whose `result` starts with ROUTING are global-mode
    traffic and are excluded from misrouting statistics.
  * TSV/CSV with a header containing `host` and optionally `ip`, `observed`, `count`.

Only host names are read; URLs are reduced to host, nothing is uploaded or written
unless --json is given. Never commit real logs (see AGENTS.md).

Status per host:
  match          observed policy == simulated policy
  indeterminate  they differ, but a rule the simulation cannot evaluate precedes the decision
                 and carries the observed policy (IP-CIDR without an IP, GEOIP without a
                 country, e.g. GEOIP,CN,DIRECT before FINAL; USER-AGENT / URL-REGEX ...)
  mismatch       they differ and no such rule could explain the observation
  no-observation, excluded-global (ROUTING global mode)
"""
import csv, datetime, ipaddress, sqlite3
from pathlib import Path
from collections import Counter
from urllib.parse import urlsplit

POL = {'DIRECT', 'PROXY', 'REJECT'}


def host_of(s):
    s = (s or '').strip()
    if '://' in s:
        s = urlsplit(s).hostname or ''
    elif s.startswith('[') and ']' in s:  # [IPv6]:port
        s = s[1:s.index(']')]
    else:
        s = s.split('/', 1)[0].rsplit(':', 1)[0] if s.count(':') == 1 else s.split('/', 1)[0]
    return s.strip('[]').lower().rstrip('.')


def ip_literal(h):
    try:
        return str(ipaddress.ip_address(h))
    except ValueError:
        return None


def read_sqlite(path, info=None):
    """Yield one record per *unique* (url, ua, result, type, created) row, like
    scripts/audit.py. Raw / unique / duplicate counts go into `info` if given."""
    con = sqlite3.connect(Path(path).resolve().as_uri() + '?mode=ro', uri=True)
    try:
        raw = con.execute('SELECT url, ua, result, type, created FROM logging').fetchall()
    finally:
        con.close()
    uniq = list(dict.fromkeys(raw))
    if info is not None:
        info.update(raw_rows=len(raw), unique_rows=len(uniq), duplicate_rows=len(raw) - len(uniq))
    for url, _ua, result, typ, created in uniq:
        res = str(result or '')
        mode = 'global' if res.upper().startswith('ROUTING') else 'rule'
        node = res.partition(' # ')[2].strip() or None  # raw label; aliased in replay()
        h = host_of(url)
        yield dict(host=h, ip=ip_literal(h), observed=str(typ or '').upper() or None, count=1,
                   mode=mode, node=node, time=created)


def time_bucket(v, granularity):
    """Bucket a `created` value (epoch s/ms or ISO-like text) to UTC day/hour; None if unknown."""
    if granularity == 'none' or v in (None, ''):
        return None
    try:
        x = float(v)
        if x > 1e11:  # milliseconds
            x /= 1000.0
        d = datetime.datetime.fromtimestamp(x, datetime.timezone.utc)
        return d.strftime('%Y-%m-%d' if granularity == 'day' else '%Y-%m-%dT%HZ')
    except (TypeError, ValueError, OverflowError, OSError):
        s = str(v).strip().replace(' ', 'T')
        try:
            d = datetime.datetime.fromisoformat(s)
        except ValueError:
            return s[:10] if granularity == 'day' else (s[:13] or None)
        # timezone-aware values are converted to UTC; naive values are taken as UTC
        d = d.astimezone(datetime.timezone.utc) if d.tzinfo else d.replace(tzinfo=datetime.timezone.utc)
        return d.strftime('%Y-%m-%d' if granularity == 'day' else '%Y-%m-%dT%HZ')


def read_table(path):
    with open(path, encoding='utf-8', newline='') as fh:
        sample = fh.read(4096)
        fh.seek(0)
        dialect = csv.excel_tab if '\t' in sample.splitlines()[0] else csv.excel
        for row in csv.DictReader(fh, dialect=dialect):
            row = {k.strip().lower(): (v or '').strip() for k, v in row.items() if k}
            h = host_of(row.get('host') or row.get('url'))
            yield dict(host=h, ip=row.get('ip') or ip_literal(h),
                       observed=(row.get('observed') or row.get('policy') or '').upper() or None,
                       count=int(row.get('count') or 1), mode=row.get('mode') or 'rule',
                       node=row.get('node') or None, time=row.get('time') or row.get('created') or None)


def read_log(path, info=None):
    p = str(path).lower()
    if p.endswith(('.db', '.sqlite', '.sqlite3')):
        return read_sqlite(path, info)
    return read_table(path)


def replay(engine, rows, time_granularity='day'):
    """Aggregate by host, ip, observed policy, mode and segment (node alias, time bucket).
    Node labels are replaced by aliases node-1, node-2, ... in order of first appearance,
    so outputs never contain node names. Returns (rows, stats) where stats also has
    a 'segments' breakdown when more than one segment exists."""
    agg, alias = {}, {}
    for r in rows:
        if not r['host']:
            continue
        node = r.get('node')
        if node is not None and node not in alias:
            alias[node] = 'node-%d' % (len(alias) + 1)
        seg = (alias.get(node), time_bucket(r.get('time'), time_granularity))
        k = (r['host'], r['ip'], r['observed'], r['mode'], seg)
        agg[k] = agg.get(k, 0) + r['count']
    out, stats, segs = [], Counter(), {}
    for (h, ip, obs, mode, seg), n in sorted(agg.items(), key=lambda x: (-x[1], x[0][0], str(x[0][4]))):
        m = engine.match(h, ip=ip)
        pred = m['policy']
        if mode == 'global':
            status = 'excluded-global'
        elif obs not in POL:
            status = 'no-observation'
        elif obs == pred:
            status = 'match'
        elif obs in m['uncertain']:
            # a rule the simulation could not evaluate (IP-CIDR without IP, GEOIP without
            # country, USER-AGENT/URL-REGEX...) precedes the decision and has the observed
            # policy, so the client may legitimately have matched it
            status = 'indeterminate'
        else:
            status = 'mismatch'
        stats[status] += n
        sk = '%s|%s' % (seg[0] or '-', seg[1] or '-')
        segs.setdefault(sk, Counter())[status] += n
        out.append(dict(host=h, ip=ip, observed=obs, predicted=pred, count=n, mode=mode, status=status,
                        node=seg[0], period=seg[1],
                        rule=m['rule'].src if m['rule'] else None, pending_geoip=m['pending']))
    st = dict(stats)
    if len(segs) > 1:
        st['segments'] = {k: dict(v) for k, v in sorted(segs.items())}
    return out, st
