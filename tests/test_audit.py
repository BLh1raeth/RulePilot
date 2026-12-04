import sqlite3
import tempfile
import unittest
from pathlib import Path
from scripts.audit import audit, host

class AuditTests(unittest.TestCase):
    def test_host(self):
        self.assertEqual(host('https://EXAMPLE.com:443/a?secret=x'), 'example.com')
        self.assertEqual(host('example.org:443'), 'example.org')
    def test_modes_dedup_privacy(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'synthetic.db'
            rows=[
                ('https://example.com/a','ua','FINAL,PROXY # node-a','PROXY','1'),
                ('https://example.com/a','ua','FINAL,PROXY # node-a','PROXY','1'),
                ('example.net','ua','ROUTING,PROXY # node-b','PROXY','2'),
                ('example.org','ua','IP-ASN,123,DIRECT','DIRECT','3'),
                ('example.net','ua','FINAL,PROXY # node-b','PROXY','4'),
            ]
            db=sqlite3.connect(p)
            db.execute('CREATE TABLE logging(url,ua,result,type,created)')
            db.executemany('INSERT INTO logging VALUES(?,?,?,?,?)',rows)
            db.commit(); db.close()
            r=audit(p)
            self.assertEqual(r['raw'],5)
            self.assertEqual(r['unique_rows'],4)
            self.assertEqual(r['modes'],{'global':1,'rules':3})
            self.assertEqual(r['rule_mode_policies'],{'PROXY':2,'DIRECT':1})
            self.assertEqual(r['identifiable_proxy_nodes'],2)
            self.assertEqual(r['final_proxy_rows'],2)
            self.assertNotIn('private_final_candidates',r)
            self.assertEqual(audit(p,True)['final_proxy_distinct_hosts'],2)

if __name__=='__main__':
    unittest.main()
