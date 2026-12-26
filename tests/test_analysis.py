import unittest, tempfile, struct, subprocess, sys, json
from pathlib import Path
from pcapparserpy import analyze, decode, records
ROOT=Path(__file__).resolve().parents[1]
class Regression(unittest.TestCase):
    def test_captures(self):
        for name,expected in {'connect':{'connect':6,'syn':1660},'stealth':{'halfopen':6,'syn':1660},'null':{'null':1668},'xmas':{'xmas':1668},'udp':{'empty_udp':1440},'combo':{'null':1668,'xmas':1668,'empty_udp':1440,'halfopen':6}}.items():
            with self.subTest(name=name):
                r=analyze(ROOT/'captures'/f'{name}_scan.pcap')
                for k,v in expected.items(): self.assertEqual(r['counts'][k],v)
                if name in ('connect','stealth','combo'): self.assertEqual(r['tcp_outcomes']['refused'],1654)
    def test_duplicate_timestamps(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x'; frame=b'\0'*14
            p.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+(struct.pack('<IIII',1,0,len(frame),len(frame))+frame)*2)
            self.assertEqual(analyze(p)['counts']['frames'],2)
    def test_invalid_capture(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x'; p.write_bytes(b'bad'); self.assertRaises(ValueError,lambda:list(records(p)))
    def test_ipv6_udp(self):
        ip=struct.pack('!IHBB16s16s',6<<28,8,17,64,b'\0'*15+b'\1',b'\0'*15+b'\2')+struct.pack('!HHHH',123,53,8,0)
        self.assertEqual(decode(ip,101,1).destination,'::2')
    def test_short_frame(self): self.assertRaises(ValueError,decode,b'',1,0)
    def test_threshold(self): self.assertRaises(ValueError,analyze,'unused',0)
    def test_cli(self):
        r=subprocess.run([sys.executable,'-m','pcapparserpy',str(ROOT/'captures/null_scan.pcap'),'--format','json'],cwd=ROOT,capture_output=True,check=True)
        self.assertEqual(json.loads(r.stdout)['counts']['null'],1668)
if __name__=='__main__': unittest.main()
