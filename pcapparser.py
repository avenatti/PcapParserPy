"""Legacy entry points; MIT, Bernard Avenatti (2019).
2.0.0: replaced broken extension checks and ambiguous scan counts.
"""
from pcapparserpy import analyze
from pcapparserpy.__main__ import main

def _count(path,kind): return analyze(path)['counts'].get(kind,0)
def null_scan(path): return _count(path,'null')
def xmas_scan(path): return _count(path,'xmas')
def udp_scan(path): return _count(path,'empty_udp')
def halfopen_scan(path): return _count(path,'halfopen')
def connect_scan(path): return _count(path,'connect')
if __name__=='__main__': main()
