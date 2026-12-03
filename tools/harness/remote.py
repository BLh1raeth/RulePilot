"""Fetch and disk-cache remote lists, with timestamps. Also reads local/file:// paths."""
import hashlib
import json
import os
import time
import urllib.request
import urllib.error
import email.utils


def _paths(cache, url):
    h = hashlib.sha1(url.encode()).hexdigest()[:16]
    return os.path.join(cache, h + '.txt'), os.path.join(cache, h + '.json')


def _local_path(url, conf_dir):
    if url.startswith('file://'):
        path = url[7:]
    elif url.startswith('http://') or url.startswith('https://'):
        return None
    else:
        path = url
    if not os.path.isabs(path) and conf_dir:
        path = os.path.join(conf_dir, path)
    return path


def fetch(url, cache, offline=False, max_age=0, timeout=30, conf_dir=None):
    """Return dict(url, status, body, error, fetched_at, last_modified, from_cache, bytes)."""
    local = _local_path(url, conf_dir)
    if local is not None:
        try:
            with open(local, encoding='utf-8', errors='replace') as fh:
                body = fh.read()
            return dict(url=url, status=200, body=body, error=None, fetched_at=time.time(),
                        last_modified=None, from_cache=False, bytes=len(body.encode('utf-8')))
        except OSError as e:
            return dict(url=url, status=None, body='', error='local file: %s' % e,
                        fetched_at=time.time(), last_modified=None, from_cache=False, bytes=0)

    os.makedirs(cache, exist_ok=True)
    body_p, meta_p = _paths(cache, url)
    meta = None
    if os.path.exists(meta_p):
        with open(meta_p, encoding='utf-8') as fh:
            meta = json.load(fh)
    fresh = meta and (time.time() - meta['fetched_at'] < max_age)
    if offline or fresh:
        if meta and os.path.exists(body_p):
            with open(body_p, encoding='utf-8', errors='replace') as fh:
                body = fh.read()
            return dict(meta, body=body, from_cache=True)
        return dict(url=url, status=None, body='', error='not in cache (offline)', fetched_at=None,
                    last_modified=None, from_cache=True, bytes=0)
    t0 = time.time()
    try:
        req = urllib.request.Request(url, headers={'User-Agent': 'rulepilot-harness/1'})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            raw = r.read()
            status = r.status
            lm = r.headers.get('Last-Modified')
            et = r.headers.get('ETag')
        body = raw.decode('utf-8', errors='replace')
        meta = dict(url=url, status=status, error=None, fetched_at=time.time(), last_modified=lm,
                    etag=et, bytes=len(raw), sha256=hashlib.sha256(raw).hexdigest(),
                    elapsed=round(time.time() - t0, 2))
        with open(body_p, 'w', encoding='utf-8') as fh:
            fh.write(body)
        with open(meta_p, 'w', encoding='utf-8') as fh:
            json.dump(meta, fh)
        return dict(meta, body=body, from_cache=False)
    except urllib.error.HTTPError as e:
        if meta and os.path.exists(body_p):
            with open(body_p, encoding='utf-8', errors='replace') as fh:
                body = fh.read()
            return dict(meta, body=body, from_cache=True, error='HTTP %s, using cache' % e.code)
        return dict(url=url, status=e.code, body='', error='HTTP %s' % e.code, fetched_at=time.time(),
                    last_modified=None, from_cache=False, bytes=0)
    except Exception as e:
        if meta and os.path.exists(body_p):
            with open(body_p, encoding='utf-8', errors='replace') as fh:
                body = fh.read()
            return dict(meta, body=body, from_cache=True, error='network failed, using cache: %s' % e)
        return dict(url=url, status=None, body='', error=str(e), fetched_at=time.time(),
                    last_modified=None, from_cache=False, bytes=0)


def age_days(lm):
    if not lm:
        return None
    try:
        return (time.time() - email.utils.parsedate_to_datetime(lm).timestamp()) / 86400
    except Exception:
        return None
