"""Offline capture analysis. MIT, Bernard Avenatti (2019)."""
# 2.0.0: streaming PCAP reader, flow correlation, scan evidence and exports.
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
import struct
import ipaddress

__version__ = '2.0.0'

@dataclass(frozen=True)
class Packet:
    timestamp: float
    source: str
    destination: str
    protocol: str
    sport: int
    dport: int
    flags: int = 0
    payload_length: int = 0
    sequence: int = 0
    acknowledgment: int = 0


def decode(data, link, timestamp):
    """Decode Ethernet (including VLAN), raw IP, or Linux cooked frames."""
    if link == 1:
        if len(data) < 14: raise ValueError('short Ethernet frame')
        kind = int.from_bytes(data[12:14], 'big'); offset = 14
        while kind in (0x8100, 0x88a8, 0x9100):
            if len(data) < offset + 4: raise ValueError('short VLAN header')
            kind = int.from_bytes(data[offset+2:offset+4], 'big'); offset += 4
        if kind not in (0x800, 0x86dd): return None
    elif link in (101, 228, 229): offset = 0
    elif link == 113:
        if len(data)<16: raise ValueError('short cooked frame')
        if data[14:16] not in (b'\x08\x00', b'\x86\xdd'): return None
        offset = 16
    elif link == 276:
        if len(data)<20: raise ValueError('short cooked frame')
        if data[:2] not in (b'\x08\x00', b'\x86\xdd'): return None
        offset = 20
    else: raise ValueError(f'unsupported link type {link}')
    ip = data[offset:]; version = ip[0] >> 4 if ip else 0
    if version == 4:
        if len(ip)<20: raise ValueError('short IPv4 header')
        pos = (ip[0]&15)*4; end = int.from_bytes(ip[2:4],'big')
        if pos<20 or end<pos or end>len(ip): raise ValueError('invalid IPv4 length')
        if int.from_bytes(ip[6:8],'big') & 0x3fff: return None
        proto=ip[9]; src=ip[12:16]; dst=ip[16:20]
    elif version == 6:
        if len(ip)<40: raise ValueError('short IPv6 header')
        pos=40; end=40+int.from_bytes(ip[4:6],'big'); proto=ip[6]; src=ip[8:24]; dst=ip[24:40]
        if end>len(ip): raise ValueError('short IPv6 payload')
        while proto in (0,43,60,51):
            if pos+2>end: raise ValueError('short extension header')
            nxt=ip[pos]; pos += (ip[pos+1]+2)*4 if proto==51 else (ip[pos+1]+1)*8; proto=nxt
        if proto==44: return None
    else: return None
    transport=ip[pos:end]
    if proto==6:
        if len(transport)<20: raise ValueError('short TCP header')
        sport,dport,seq,ack=struct.unpack_from('!HHII',transport); h=(transport[12]>>4)*4
        if not 20<=h<=len(transport): raise ValueError('invalid TCP header length')
        flags=transport[13] | ((transport[12]&1)<<8); length=len(transport)-h
    elif proto==17:
        if len(transport)<8: raise ValueError('short UDP header')
        sport,dport,n=struct.unpack_from('!HHH',transport)
        if not 8<=n<=len(transport): raise ValueError('invalid UDP length')
        flags=seq=ack=0; length=n-8
    else: return None
    return Packet(timestamp,str(ipaddress.ip_address(src)),str(ipaddress.ip_address(dst)), 'TCP' if proto==6 else 'UDP',sport,dport,flags,length,seq,ack)


def records(path):
    """Yield timestamp, link type, frame. Classic PCAP, both byte orders."""
    with open(path,'rb') as f:
        magic=f.read(4)
        formats={b'\xd4\xc3\xb2\xa1':('<',1e6),b'\xa1\xb2\xc3\xd4':('>',1e6),b'\x4d\x3c\xb2\xa1':('<',1e9),b'\xa1\xb2\x3c\x4d':('>',1e9)}
        if magic not in formats: raise ValueError('unsupported capture format (classic PCAP required)')
        order,scale=formats[magic]; header=f.read(20)
        if len(header)!=20: raise ValueError('truncated global header')
        major,minor,_,_,snap,link=struct.unpack(order+'HHIIII',header); link &= 0xffff
        if (major,minor)!=(2,4) or link not in (1,101,113,228,229,276): raise ValueError('unsupported PCAP version or link type')
        while h:=f.read(16):
            if len(h)!=16: raise ValueError('truncated record header')
            sec,frac,n,original=struct.unpack(order+'IIII',h)
            if n>min(snap,16*1024*1024) or n>original or frac>=scale: raise ValueError('invalid record length or timestamp')
            data=f.read(n)
            if len(data)!=n: raise ValueError('truncated record')
            yield sec+frac/scale,link,data


def analyze(path, threshold=10):
    """Summarize observed evidence; not a determination of malicious intent."""
    if threshold<1: raise ValueError('threshold must be positive')
    counts=Counter(); groups=defaultdict(set); flows={}; outcomes=Counter(); sources=Counter()
    def evidence(kind,p):
        counts[kind]+=1; groups[kind,p.source,p.destination].add(p.dport)
    for ts,link,raw in records(path):
        counts['frames']+=1
        try: p=decode(raw,link,ts)
        except (ValueError,struct.error): counts['malformed']+=1; continue
        if p is None: counts['skipped']+=1; continue
        counts[p.protocol]+=1; sources[p.source]+=1
        if p.protocol=='UDP':
            evidence('udp',p)
            if not p.payload_length: evidence('empty_udp',p)
            continue
        key=(p.source,p.sport,p.destination,p.dport); reverse=(p.destination,p.dport,p.source,p.sport); flags=p.flags
        if flags==0: evidence('null',p)
        elif flags==0x29: evidence('xmas',p)
        elif flags==1: evidence('fin',p)
        elif flags & 0x3f == 2:
            evidence('syn',p)
            if key not in flows or flows[key][0].sequence!=p.sequence: flows[key]=(p,'pending',None)
        elif reverse in flows and flags & 0x12 == 0x12 and not flags&4:
            initial,state,_=flows[reverse]
            if state=='pending' and p.timestamp>=initial.timestamp and p.acknowledgment==(initial.sequence+1)%2**32: flows[reverse]=(initial,'synack',p)
        elif reverse in flows and flags&4:
            initial,state,_=flows[reverse]
            if state=='pending' and flags&16 and p.acknowledgment==(initial.sequence+1)%2**32 and p.timestamp>=initial.timestamp:
                outcomes['refused']+=1; del flows[reverse]
        elif key in flows:
            initial,state,response=flows[key]
            if state=='synack' and p.timestamp>=response.timestamp:
                if flags&4: evidence('halfopen',initial); outcomes['halfopen']+=1; del flows[key]
                elif flags&16 and not flags&2 and p.acknowledgment==(response.sequence+1)%2**32 and p.sequence==(initial.sequence+1)%2**32:
                    evidence('connect',initial); outcomes['connect']+=1; del flows[key]
    outcomes.update(state for _,state,_ in flows.values())
    return {'counts':dict(counts),'tcp_outcomes':dict(outcomes),'top_sources':dict(sources.most_common(20)), 'observations':[{'type':kind,'source':src,'destination':dst,'unique_ports':len(ports),'ports':sorted(ports),'threshold_met':len(ports)>=threshold} for (kind,src,dst),ports in sorted(groups.items())]}
