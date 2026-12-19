import os, json, socket, ssl, hashlib, ipaddress, re, sys
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlparse
import dns.resolver
try:
 import phonenumbers as pn
 from phonenumbers import carrier, geocoder, timezone as ptz
except ImportError:
 pn=None
import requests
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.prompt import Prompt, Confirm
C=Console(); ROOT=Path(__file__).resolve().parent; HISTORY=ROOT/'history.jsonl'
S=requests.Session(); S.trust_env=False; S.headers['User-Agent']='X-OSINT/1.2'
def ask(s): return Prompt.ask(s).strip()
def domain(s):
 s=s.strip().rstrip('.').encode('idna').decode().lower()
 if not re.fullmatch(r'(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,63}',s): raise ValueError('Invalid domain')
 return s
def records(d,t):
 try: return [str(x) for x in dns.resolver.resolve(d,t,lifetime=5)]
 except Exception as e: return {'status':type(e).__name__}
def spf(d):
 r=records(d,'TXT')
 return [x for x in r if x.strip(chr(34)).lower().startswith('v=spf1')] if isinstance(r,list) else r
def email():
 e=ask('Email'); local,sep,d=e.rpartition('@')
 if not sep or not local or len(local)>64 or len(e)>254 or '@' in local or local.startswith('.') or local.endswith('.') or '..' in local or any(c.isspace() for c in local): raise ValueError('Invalid email syntax')
 d=domain(d); return {'domain':d,'syntax':'valid (mailbox not verified)','MX':records(d,'MX'),'SPF':spf(d),'TXT':records(d,'TXT'),'DMARC':records('_dmarc.'+d,'TXT')}
def phone():
 if pn is None: raise ValueError('Phone module dependency missing. Run ./start.sh again.')
 p=pn.parse(ask('Phone in international format (+...)'),None)
 return {'valid':pn.is_valid_number(p),'possible':pn.is_possible_number(p),'region':pn.region_code_for_number(p),'description':geocoder.description_for_number(p,'en'),'original_carrier':carrier.name_for_number(p,'en'),'timezones':list(ptz.time_zones_for_number(p)),'note':'Numbering-plan metadata, not live location or owner identity'}
def dnsinfo():
 d=domain(ask('Domain')); return {t:records(d,t) for t in ['A','AAAA','MX','NS','TXT','CAA','SOA','DS','DNSKEY']}
def ipinfo():
 p=ipaddress.ip_address(ask('IP')); out={'version':p.version,'global':p.is_global,'private':p.is_private,'loopback':p.is_loopback,'reverse_pointer':p.reverse_pointer}
 if p.is_global: out['PTR']=records(p.reverse_pointer,'PTR')
 return out
def authorized():
 if not Confirm.ask('Do you own this target or have explicit permission to test it?',default=False): raise ValueError('Authorization required')
def webcheck():
 authorized(); d=domain(ask('HTTPS domain')); r=S.get('https://'+d,timeout=10,allow_redirects=False,stream=True)
 with r:
  keys=['Strict-Transport-Security','Content-Security-Policy','X-Content-Type-Options','X-Frame-Options','Referrer-Policy','Permissions-Policy']; return {'status':r.status_code,'headers':{k:r.headers.get(k,'not present') for k in keys},'note':'Missing headers are contextual observations, not confirmed vulnerabilities'}
def tls():
 authorized(); d=domain(ask('Domain'))
 with socket.create_connection((d,443),timeout=8) as raw:
  with ssl.create_default_context().wrap_socket(raw,server_hostname=d) as s: return {'protocol':s.version(),'cipher':s.cipher(),'certificate':s.getpeercert(),'days_remaining':int((ssl.cert_time_to_seconds(s.getpeercert()['notAfter'])-datetime.now(timezone.utc).timestamp())//86400)}
def fileinfo():
 p=Path(ask('Local file')).expanduser(); h=hashlib.sha256(); m=hashlib.sha512(); b=hashlib.blake2b()
 if not p.is_file(): raise ValueError('Select a regular file')
 with p.open('rb') as f:
  for chunk in iter(lambda:f.read(1024*1024),b''): h.update(chunk); m.update(chunk); b.update(chunk)
 return {'name':p.name,'bytes':p.stat().st_size,'sha256':h.hexdigest(),'sha512':m.hexdigest(),'blake2b':b.hexdigest(),'modified_utc':datetime.fromtimestamp(p.stat().st_mtime,timezone.utc).isoformat()}
def rdap():
 d=domain(ask('Domain')); r=S.get('https://rdap.org/domain/'+d,timeout=12); r.raise_for_status(); j=r.json(); return {k:j.get(k) for k in ['ldhName','status','events','nameservers','secureDNS']}
def indicator():
 s=ask('URL or IP indicator (offline analysis)'); u=urlparse(s if '://' in s else '//'+s); host=u.hostname or ''; return {'host':host,'scheme':u.scheme,'embedded_credentials':bool(u.username),'punycode': 'xn--' in host,'note':'Heuristic only; no reputation verdict'}
def catalog():
 p=ROOT/'platforms.json'; data=json.loads(p.read_text()); return {'entries':len(data),'platforms':[x['name'] for x in data],'note':'Manual links for authorized self-audit; no bulk account enumeration'}
def username():
 authorized(); name=ask('Your authorized username');
 if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',name): raise ValueError('Invalid username')
 data=json.loads((ROOT/'platforms.json').read_text()); return {'manual_review_links':{x['name']:x['url'].replace('{username}',name) for x in data},'note':'Links are candidates only; existence and identity are not verified'}
def history():
 runs=[]; skipped=0
 if HISTORY.exists():
  for line in HISTORY.read_text().splitlines():
   try: runs.append(json.loads(line))
   except json.JSONDecodeError: skipped+=1
 return {'runs':runs,'corrupt_lines_skipped':skipped}
def export():
 p=ROOT/('report-'+datetime.now().strftime('%Y%m%d-%H%M%S')+'.json'); p.write_text(json.dumps(history(),indent=2)); return {'saved':str(p)}
def diag(): return {'python':sys.version,'directory':str(ROOT),'network_timeout_seconds':12,'phone_dependency_available':pn is not None,'platform_catalog':len(json.loads((ROOT/'platforms.json').read_text()))}
def subdomain():
 d=domain(ask('Known subdomain to inspect')); return {'name':d,'A':records(d,'A'),'AAAA':records(d,'AAAA'),'CNAME':records(d,'CNAME')}
MODULES=[('Email Intelligence',email),('Username Intelligence',username),('Global Phone Intelligence',phone),('Domain Intelligence',rdap),('IP Intelligence',ipinfo),('DNS & MX Analysis',dnsinfo),('Website Security Analysis',webcheck),('SSL Certificate Intelligence',tls),('Subdomain Intelligence',subdomain),('File Metadata Analysis',fileinfo),('Threat Indicator Analysis',indicator),('Platform Database',catalog),('Investigation History',history),('Export Reports',export),('System Diagnostics',diag)]
def main():
 os.umask(0o077)
 while True:
  if C.is_terminal: C.clear()
  C.print(Panel('[bold bright_green]X OSINT[/]\n[cyan]CREATED BY INFINITY X BEAST[/]\n[dim]Authorized security research | v1.2[/]',border_style='bright_green')); t=Table(show_header=False,box=None); t.add_column(style='bright_green'); t.add_column()
  for i,(name,_) in enumerate(MODULES,1): t.add_row(f'[{i:02}]',name)
  t.add_row('[00]','Exit'); C.print(t); choice=ask('X OSINT > Select module')
  if choice in ('0','00'): break
  try:
   i=int(choice)-1
   if not 0<=i<len(MODULES): raise ValueError('Invalid module')
   name,fn=MODULES[i]
   result=fn(); C.print_json(data=result)
   if i<12 and Confirm.ask('Save result locally?',default=False):
    with HISTORY.open('a') as f: f.write(json.dumps({'time':datetime.now(timezone.utc).isoformat(),'module':name,'result':result})+'\n')
  except (Exception,KeyboardInterrupt) as e: C.print('Error: '+str(e),style='red',markup=False)
  ask('Press Enter to return')
if __name__=='__main__':
 try: main()
 except (KeyboardInterrupt, EOFError): C.print('X OSINT closed.',style='cyan')
