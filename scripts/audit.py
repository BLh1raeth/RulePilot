"""Offline Shadowrocket log audit. Output contains aggregate counts only by default."""
import argparse, collections, json, sqlite3
from pathlib import Path
from urllib.parse import urlsplit

def host(value):
    try:
        value=str(value or '')
        return (urlsplit(value if '://' in value else '//'+value).hostname or '').lower().rstrip('.')
    except ValueError:
        return ''

def audit(path, show_hosts=False):
    db=sqlite3.connect(Path(path).resolve().as_uri()+'?mode=ro', uri=True)
    try:
        raw=db.execute('SELECT url,ua,result,type,created FROM logging').fetchall()
    finally:
        db.close()
    rows=set(raw); modes=collections.Counter(); policies=collections.Counter(); final=collections.Counter(); nodes=set()
    for url,ua,result,policy,created in rows:
        rule,_,node=str(result or '').partition(' # ')
        mode='global' if rule.startswith('ROUTING,') else 'rules' if rule.startswith(('DOMAIN,','DOMAIN-SUFFIX,','DOMAIN-KEYWORD,','DOMAIN-SET,','RULE-SET,','GEOIP,','IP-CIDR,','IP-CIDR6,','IP-ASN,','FINAL,','DOMAIN-WILDCARD,','URL-REGEX,')) else 'unknown'
        modes[mode]+=1
        if mode!='rules': continue
        policies[str(policy)]+=1
        if policy=='PROXY' and node: nodes.add(node)
        if rule=='FINAL,PROXY': final[host(url)]+=1
    out={'raw':len(raw),'unique_rows':len(rows),'duplicate_rows':len(raw)-len(rows),'modes':dict(modes),'rule_mode_policies':dict(policies),'identifiable_proxy_nodes':len(nodes),'final_proxy_rows':sum(final.values()),'final_proxy_distinct_hosts':len(final)}
    if show_hosts: out['private_final_candidates']=final.most_common()
    return out

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('db',type=Path);p.add_argument('--show-hosts',action='store_true',help='Private output: never commit or share without redaction');a=p.parse_args();print(json.dumps(audit(a.db,a.show_hosts),ensure_ascii=False,indent=2))
