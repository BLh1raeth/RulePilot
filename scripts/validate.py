"""Local subset validator; deliberately does not emulate remote sets, GEOIP or client DNS."""
from pathlib import Path
import argparse, ipaddress, re
from legacy_v3_migrate import parse, ADD

def get_rules(text):
    body=text.split('[Rule]',1)[1].split('[URL Rewrite]',1)[0]
    return [parse(l) for l in body.splitlines() if l.strip() and not l.lstrip().startswith('#')]
class Matcher:
    def __init__(self, rr):
        self.exact={};self.suffix={};self.keywords=[];self.final=None
        for i,r in enumerate(rr):
            k=r[0]
            if k=='DOMAIN': self.exact.setdefault(r[1].lower(),(i,r[2]))
            elif k=='DOMAIN-SUFFIX': self.suffix.setdefault(r[1].lower(),(i,r[2]))
            elif k=='DOMAIN-KEYWORD':self.keywords.append((i,r[1].lower(),r[2]))
            elif k=='FINAL':self.final=(i,r[1])
    def match(self, host):
        h=host.lower().rstrip('.'); a=h.split('.'); hits=[]
        if h in self.exact: hits.append(self.exact[h])
        for j in range(len(a)):
            if (s:='.'.join(a[j:])) in self.suffix: hits.append(self.suffix[s])
        hits += [(i,p) for i,k,p in self.keywords if k in h]
        return min(hits)[1] if hits else None

def validate(old,new):
    a,b=get_rules(old),get_rules(new)
    assert a[-1]==b[-1]==('FINAL','PROXY')
    assert b[-2]==('GEOIP','CN','DIRECT')
    assert len(b)==len(set(b))
    assert set(a)<=set(b), 'Existing rules lost'
    seen={}
    for r in b:
        key=r[:1] if r[0]=='FINAL' else r[:2];assert key not in seen, f'Conflict {key}';seen[key]=r
        if r[0] in ('IP-CIDR','IP-CIDR6'):ipaddress.ip_network(r[1],strict=True)
    assert '[MITM]\nenable = false' in new
    assert not re.search(r'^\s*(ca-p12|ca-passphrase|update-url)\s*=',new,re.M|re.I)
    x,y=Matcher(a),Matcher(b)
    hosts={r[1] for r in a if r[0] in ('DOMAIN','DOMAIN-SUFFIX')}
    changed=[h for h in sorted(hosts) if x.match(h)!=y.match(h)]
    tests={d:'DIRECT' for group in ADD.values() for _,d in group}
    tests.update({'wx.qlogo.cn':'DIRECT','prewxacode.wxqcloud.qq.com.cn':'DIRECT','api.xiaoheihe.cn':'DIRECT','api.youpin898.com':'DIRECT','api.c5game.com':'DIRECT','api5-hl.qishui.com':'DIRECT','chatgpt.com':'PROXY','steamcommunity.com':'PROXY','api.steampowered.com':'PROXY','news-events.apple.com':'PROXY','amazon-adsystem.com':'REJECT','ad.12306.cn':'REJECT','doubleclick.net':'REJECT','eclick.baidu.com':'REJECT','cdn-ali.content.steamchina.com':'DIRECT'})
    for h,p in tests.items(): assert y.match(h)==p,(h,y.match(h),p)
    print('rules',len(a),'->',len(b),'local regression cases',len(tests),'old domain keys checked',len(hosts),'old domain result changes',changed)
    return len(tests),len(hosts),changed

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('old',type=Path);p.add_argument('new',type=Path);a=p.parse_args();validate(a.old.read_text(),a.new.read_text())
