"""Local V3 migration; original input is required, not redistributed."""
from pathlib import Path
import re, argparse, collections

CHINA_NEW = 'RULE-SET,https://raw.githubusercontent.com/poohyeban/shadowrocket-rules/main/rules/China/Sources/China-v2fly-Domain.list,DIRECT,update-interval=86400'
ADD = {
'Tencent & WeChat': [('DOMAIN-SUFFIX','qlogo.cn'),('DOMAIN-SUFFIX','wxqcloud.qq.com.cn')],
'Gaming & inventory': [('DOMAIN-SUFFIX','xiaoheihe.cn'),('DOMAIN','imgheybox.max-c.com'),('DOMAIN','img.zbt.com'),('DOMAIN','resources.zbt.com')],
'ByteDance': [('DOMAIN-SUFFIX','bytemaimg.com'),('DOMAIN-SUFFIX','bytemastatic.com'),('DOMAIN','perfops.byte-test.com')],
'JD resources': [('DOMAIN','jstatic.3.cn')],
'Apple certificate and system': [('DOMAIN','ocsp.digicert.cn'),('DOMAIN','cacerts.digicert.cn'),('DOMAIN','configuration.apple.com'),('DOMAIN','time.apple.com'),('DOMAIN','time-ios.apple.com'),('DOMAIN','weatherkit.apple.com'),('DOMAIN','amp-api.sandbox.apple.com'),('DOMAIN','register-development.appattest.apple.com')],
}

def parse(line):
    return tuple(x.strip() for x in line.split(' //',1)[0].split(','))
def rules(lines):
    return [s.strip() for s in lines if s.strip() and not s.lstrip().startswith('#')]
def group_dom(line):
    h=parse(line)[1]
    sets={
      'Tencent & WeChat': 'qq.com tencent.com qpic.cn gtimg.cn gtimg.com wechat.com weixin.com wechatpay.com tenpay.com qcloud.com myqcloud.com',
      'Gaming & inventory':'c5game.com igxe.cn buff.163.com youpin898.com youpinimg.com',
      'ByteDance':'douyin.com douyinvod.com douyinpic.com douyinstatic.com amemv.com snssdk.com pstatp.com byteimg.com bytedance.com bytedance.net toutiao.com toutiaoimg.com ixigua.com',
      'JD resources':'jd.com 360buyimg.com jdpay.com',
      'DNS bootstrap':'doh.pub dns.alidns.com',
      'Apple regional resources':'mzstatic.com apple.com.cn',
    }
    for k, vals in sets.items():
        if any(h==v or h.endswith('.'+v) for v in vals.split()): return k
    return 'Other domestic services'

def build(src, private_rules=()):
    before, rest=src.split('[Rule]',1); body, tail=rest.split('[URL Rewrite]',1)
    blocks={}; cur=None
    for line in body.splitlines():
        m=re.match(r'# (\d\d) \|',line)
        if m: cur=int(m[1]); blocks[cur]=[]
        elif cur and line.strip() and not line.lstrip().startswith('#'): blocks[cur].append(line.strip())
    assert set(blocks)==set(range(1,15)), 'Unexpected V3 source layout'
    sections=[]
    def put(name,lines): sections.append((name,lines))
    put('01 Explicit advertising conflict fixes',blocks[1])
    put('02 Narrow business exceptions',blocks[2]+list(private_rules))
    put('03 Apple system: exact candidates (test on device)',blocks[3]+[','.join((k,d,'DIRECT')) for k,d in ADD['Apple certificate and system']])
    put('04 Legacy proxy compatibility exceptions',blocks[4])
    put('05 Local advertising and telemetry snapshot (legacy; not auto-pruned)',blocks[5])
    put('06 Steam mainland downloads',blocks[6]+blocks[7])
    put('07 Archived advertising supplement (compatibility only)',blocks[8])
    put('08 Overseas services and diagnostics',blocks[9])
    domestic=collections.defaultdict(list)
    for line in blocks[10]: domestic[group_dom(line)].append(line)
    for group, additions in ADD.items():
        if group!='Apple certificate and system': domestic[group].extend(','.join((k,d,'DIRECT')) for k,d in additions)
    for group, lines in domestic.items(): put('09 Domestic / '+group,lines)
    put('10 Archived overseas rulesets (compatibility only)',blocks[11])
    put('11 Maintained China domain source (new; policy-free)',[CHINA_NEW])
    put('12 Archived China domain fallback (migration compatibility)',blocks[12])
    put('13 IP-only rules (no-resolve)',blocks[13])
    put('14 GEOIP and final',blocks[14])
    seen={}; dup=0; out=[]; counts={}
    for name, lines in sections:
        kept=[]
        for line in lines:
            p=parse(line); key=p[:1] if p[0]=='FINAL' else p[:2]
            if key in seen:
                if seen[key]!=p: raise ValueError('conflicting rule '+str(key))
                dup+=1;continue
            seen[key]=p;kept.append(line)
        counts[name]=len(kept);out += ['', '# '+name, *kept]
    head=before.replace('Personal Balanced V3 |','Personal Balanced V3.1 |').replace('基于 V2.1 / Johnshall；公共列表来自 blackmatrix7。','基于 V3 / Johnshall；blackmatrix7 归档兼容，国内规则新增 poohyeban。')
    return head+'[Rule]\n'+'\n'.join(out)+'\n\n[URL Rewrite]'+tail,counts,dup

if __name__=='__main__':
    a=argparse.ArgumentParser();a.add_argument('source',type=Path);a.add_argument('output',type=Path);a.add_argument('--private-rules',type=Path);args=a.parse_args()
    text,counts,dup=build(args.source.read_text(),rules(args.private_rules.read_text().splitlines()) if args.private_rules else ());args.output.write_text(text);print('rules',sum(counts.values()),'duplicates removed',dup);print('\n'.join(f'{k}: {v}' for k,v in counts.items()))
