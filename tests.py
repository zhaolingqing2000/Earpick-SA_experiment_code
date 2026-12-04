"""Targeted algebra, mutation and reference in-memory state tests; no production keys."""
from bench import *
from collections import Counter

counts=Counter()
def check(label, value):
    assert value,label
    counts[label]+=1

class Session:

    def __init__(self,reg,i):self.reg=reg;self.i=i;self.entries={}
    def first(self,sid,co,rng):
        if sid in self.entries:
            e=self.entries[sid];return e['m'] if e['ctx']==co[0] else None
        m,w=sign1('SA',self.reg,co,self.i,rng);self.entries[sid]={'ctx':co[0],'m':m,'w':w,'status':'unused'};return m
    def second(self,sid,co,view,rng):
        e=self.entries.get(sid)
        if e is None or e['ctx']!=co[0]:return None
        if e['status']=='done':return e['out'] if e['view']==tuple(view) else None
        if e['status']!='unused':return None
        e['status']='used';w=e.pop('w')
        try:
            d=derive('SA',self.reg,co,view)
            if sem(view[self.i])!=sem(e['m']):return None
        except AssertionError:return None
        v,b,c=d;r,s=w[0][b];i=self.i;p=(i,v,b,c,(r+c*self.reg[3][i]*self.reg[0][i])%P,s)
        out=(p,auth('SA',self.reg,co,view[i],w,p,b,rng));e.update(status='done',out=out,view=tuple(view));return out

for trial in range(32):
    rng=random.Random(90000+trial);reg=setup(4,rng);sid=hb('test',trial);co=context(reg,sid)
    pairs=[sign1('SA',reg,co,i,rng) for i in range(4)];view=[m for m,w in pairs];d=derive('SA',reg,co,view);v,b,c=d
    i=trial%4;m,w=pairs[i];z,y=w[0][b];p=(i,v,b,c,(z+c*reg[3][i]*reg[0][i])%P,y);tag=auth('SA',reg,co,m,w,p,b,rng)
    alt=sign1('SA',reg,co,i,rng)[0];cs=list(m[2]);cs[1-b]=alt[2][1-b];sub=m[:2]+(tuple(cs),)+m[3:]
    check('SA rejects dormant commitment substitution',not r1vf('SA',reg,co,sub))
    mts,_=sign1('TS',reg,co,i,rng);subts=mts[:2]+(tuple(cs),)+mts[3:]
    check('TS DLEQ alone accepts commitment substitution',r1vf('TS',reg,co,subts))

    ctx,mu,D,U=co;rho=rand(rng);A=base(rho);E=mul(rho,D);e=r1hash('SA',ctx,D,reg[1][i],i,m[1],m[2],A,E,m[6]);rer=m[:3]+(A,E,(rho+e*reg[0][i])%P,m[6]);vv=view[:];vv[i]=rer
    check('same semantic view after re-proving',derive('SA',reg,co,vv)==d and judge('SA',reg,co,view,'R1',m,rer) is None)
    vv=view[:];j=(i+1)%4;vv[j]=sign1('SA',reg,co,j,rng)[0];dv=derive('SA',reg,co,vv)
    check('different view cannot frame response',dv[0]!=v and judge('SA',reg,co,vv,'invalid',(p,tag)) is None)
    wrong=(i,v,1-b,c,p[4],p[5]);tw=auth('SA',reg,co,m,w,wrong,b,rng)
    check('authenticated wrong branch attributed',judge('SA',reg,co,view,'invalid',(wrong,tw))==i)
    wrong=(i,v,b,(c+1)%P,p[4],p[5]);tw=auth('SA',reg,co,m,w,wrong,b,rng)
    check('authenticated wrong challenge attributed',judge('SA',reg,co,view,'invalid',(wrong,tw))==i)

    a=rand(rng);U0=pm(a,B);r,s=rand(rng),rand(rng);cr=rep(B,U0,r,s);delta=rand(rng);r2=(r-a*delta)%P;s2=(s+delta)%P
    check('lossy alternative opening',rep(B,U0,r2,s2)==cr)
    q1,q2=rand(rng),rand(rng);W=rep(B,U0,q1,q2);e=hs('lossy',cr,W);aa=(q1+e*r2)%P;bb=(q2+e*s2)%P
    check('lossy proof reconstruction',pa(rep(B,U0,aa,bb),pm(-e,cr))==W)


    st=Session(reg,i);mi=st.first(sid,co,rng);check('R1 idempotent retry',st.first(sid,co,rng)==mi)
    wrongco=(co[0]+b'wrong',)+co[1:];check('R1 context conflict rejected',st.first(sid,wrongco,rng) is None)
    vv=view[:];vv[i]=mi;rr=st.second(sid,co,vv,rng);check('R2 initial valid',rr is not None)
    check('R2 idempotent retry',st.second(sid,co,vv,rng)==rr)
    vv2=vv[:];vv2[j]=sign1('SA',reg,co,j,rng)[0];check('R2 distinct retry rejected',st.second(sid,co,vv2,rng) is None)
    st2=Session(reg,i);mi2=st2.first(sid,co,rng);vv[i]=mi2
    check('failed attempt consumes state',st2.second(sid,co,vv[:-1],rng) is None and st2.second(sid,co,vv,rng) is None)
print(json.dumps(dict(counts),indent=2));json.dump(dict(counts),open('tests.json','w'),indent=2)
