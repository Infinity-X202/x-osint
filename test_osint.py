import unittest, tempfile, hashlib
from pathlib import Path
from unittest.mock import patch, Mock
import x_osint as x
class Tests(unittest.TestCase):
 def run_module(self, fn, value):
  with patch.object(x,'ask',return_value=value): return fn()
 def test_email(self):
  with patch.object(x,'records',return_value=['"v=spf1 -all"']):
   self.assertEqual(self.run_module(x.email,'test@example.org')['domain'],'example.org')
   with self.assertRaises(ValueError): self.run_module(x.email,'a..b@example.org')
 def test_username(self):
  with patch.object(x,'authorized'): self.assertIn('GitHub',self.run_module(x.username,'example')['manual_review_links'])
 def test_phone(self):
  if x.pn is None: self.skipTest('phonenumbers unavailable')
  self.assertIn('valid',self.run_module(x.phone,'+12025550123'))
 def test_rdap(self):
  r=Mock(); r.json.return_value={'ldhName':'example.org'}
  with patch.object(x.S,'get',return_value=r): self.assertEqual(self.run_module(x.rdap,'example.org')['ldhName'],'example.org')
 def test_ip(self): self.assertTrue(self.run_module(x.ipinfo,'127.0.0.1')['loopback'])
 def test_dns(self):
  with patch.object(x,'records',return_value=[]): self.assertIn('DNSKEY',self.run_module(x.dnsinfo,'example.org'))
 def test_web(self):
  r=Mock(); r.__enter__=Mock(return_value=r); r.__exit__=Mock(); r.headers={}; r.status_code=200
  with patch.object(x,'authorized'),patch.object(x.S,'get',return_value=r): self.assertEqual(self.run_module(x.webcheck,'example.org')['status'],200)
 def test_tls(self):
  with patch.object(x,'authorized'),patch.object(x.socket,'create_connection'),patch.object(x.ssl,'create_default_context') as ctx:
   s=ctx.return_value.wrap_socket.return_value.__enter__.return_value; s.version.return_value='TLSv1.3'; s.getpeercert.return_value={'notAfter':'Jan  1 00:00:00 2035 GMT'}
   self.assertEqual(self.run_module(x.tls,'example.org')['protocol'],'TLSv1.3')
 def test_subdomain(self):
  with patch.object(x,'records',return_value=[]): self.assertIn('CNAME',self.run_module(x.subdomain,'www.example.org'))
 def test_file(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'a'; p.write_bytes(b'abc'); self.assertEqual(self.run_module(x.fileinfo,str(p))['sha256'],hashlib.sha256(b'abc').hexdigest())
 def test_indicator(self): self.assertTrue(self.run_module(x.indicator,'https://user@example.org')['embedded_credentials'])
 def test_catalog(self): self.assertEqual(x.catalog()['entries'],8)
 def test_history(self):
  with tempfile.TemporaryDirectory() as d:
   p=Path(d)/'history'; p.write_text('{}\nbad\n');
   with patch.object(x,'HISTORY',p): self.assertEqual(x.history()['corrupt_lines_skipped'],1)
 def test_export(self):
  with tempfile.TemporaryDirectory() as d:
   with patch.object(x,'ROOT',Path(d)),patch.object(x,'history',return_value={'runs':[]}): self.assertTrue(Path(x.export()['saved']).exists())
 def test_diag(self): self.assertIn('python',x.diag())
if __name__=='__main__': unittest.main()
