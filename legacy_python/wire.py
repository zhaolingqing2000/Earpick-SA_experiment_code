"""Fixed-width logical protocol wire formats. The session context is conveyed separately."""
from bench import P,sc,lib
import struct

def idx(i):return struct.pack('<I',i+1)
def getidx(b,n):
    i=struct.unpack('<I',b)[0]-1
    if not 0<=i<n:raise ValueError('index')
    return i
def scalar(b):
    if len(b)!=32:raise ValueError('length')
    x=int.from_bytes(b,'little')
    if x>=P:raise ValueError('noncanonical scalar')
    return x
def pt(b):
    if len(b)!=32 or lib.crypto_core_ristretto255_is_valid_point(b)!=1:raise ValueError('point')
    return b
def r1(mode,m):
    i,Z,cs,A,E,t,ep=m
    return idx(i)+Z+b''.join(cs[0]+cs[1])+A+E+sc(t)+ep

def parse1(mode,b,n):
    if len(b)!=260+(32 if mode=='EP' else 0):raise ValueError('length')
    i=getidx(b[:4],n);p=[b[j:j+32] for j in range(4,len(b),32)]
    return i,pt(p[0]),((pt(p[1]),pt(p[2])),(pt(p[3]),pt(p[4]))),pt(p[5]),pt(p[6]),scalar(p[7]),pt(p[8]) if mode=='EP' else b''
def r2(mode,m):
    p,tag=m;i,v,b,c,z,y=p
    if mode=='TS':return sc(z)+sc(y)
    return idx(i)+v+bytes([b])+sc(c)+sc(z)+sc(y)+b''.join(sc(a) for a in tag)
def parse2(mode,b,n):
    if mode=='TS':
        if len(b)!=64:raise ValueError('length')
        return scalar(b[:32]),scalar(b[32:])
    if len(b)!=133+(96 if mode=='SA' else 64):raise ValueError('length')
    i=getidx(b[:4],n);v=b[4:36];bit=b[36]
    if bit not in (0,1):raise ValueError('branch')
    p=[scalar(b[j:j+32]) for j in range(37,len(b),32)]
    return (i,v,bit,*p[:3]),tuple(p[3:])
def sig(s):
    b,c,z,y=s;return bytes([b])+sc(c)+sc(z)+sc(y)
