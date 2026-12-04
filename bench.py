import ctypes as C, hashlib, struct, random, time, csv, sys, platform, json, os, math
from ctypes.util import find_library
lib=C.CDLL(find_library('sodium'));lib.sodium_init();lib.sodium_version_string.restype=C.c_char_p
P=2**252+27742317777372353535851937790883648493; I=b'\0'*32
buf=lambda:C.create_string_buffer(32)
def sc(x):return (x%P).to_bytes(32,'little')
def enc(*args):
    out=[]
    for a in args:
        if isinstance(a,int):a=sc(a)
        elif isinstance(a,str):a=a.encode()
        elif isinstance(a,(tuple,list)):a=enc(*a)
        out.append(struct.pack('<I',len(a))+a)
    return b''.join(out)
def hs(tag,*a):return int.from_bytes(hashlib.sha512(enc(tag,*a)).digest(),'little')%P
def hb(tag,*a):return hashlib.sha256(enc(tag,*a)).digest()
def point(tag,*a):
    o=buf();assert lib.crypto_core_ristretto255_from_hash(o,hashlib.sha512(enc(tag,*a)).digest())==0;return o.raw
def mul(k,a):
    k%=P
    if not k or a==I:return I
    o=buf();assert lib.crypto_scalarmult_ristretto255(o,sc(k),a)==0;return o.raw
def base(k):
    if not k%P:return I
    o=buf();assert lib.crypto_scalarmult_ristretto255_base(o,sc(k))==0;return o.raw
def add(a,b):
    o=buf();assert lib.crypto_core_ristretto255_add(o,a,b)==0;return o.raw
def pa(a,b):return tuple(add(x,y) for x,y in zip(a,b))
def pm(k,a):return tuple(mul(k,x) for x in a)
def rep(B,U,r,s):return pa(pm(r,B),pm(s,U))
def psum(xs):
    z=(I,I)
    for a in xs:z=pa(z,a)
    return z
def gsum(xs):
    z=I
    for a in xs:z=add(z,a)
    return z
G=base(1);H=point('system-h');B=(G,H)
def rand(r):return r.randrange(1,P)
def setup(n,r):
    f=[rand(r) for _ in range(n)];x=[]
    for i in range(1,n+1):
        v=0
        for a in reversed(f):v=(v*i+a)%P
        x.append(v)
    return x,[pm(a,B) for a in x],pm(f[0],B),[((-1)**(i-1)*math.comb(n,i))%P for i in range(1,n+1)]
def context(reg,sid):
    x,Ks,K,L=reg;n=len(x);mu=hb('message',sid);ctx=enc('v1',sid,mu,B,K,n,tuple(range(1,n+1)),Ks)
    return ctx,mu,point('D',K,mu),[(point('U0',j,K,mu),point('U1',j,K,mu)) for j in range(2)]
def r1hash(mode,ctx,D,K,i,Z,cs,A,E,ep):
    return hs('dleq',G,D,K[0],Z,A,E) if mode=='TS' else hs('r1',ctx,i,G,D,K[0],Z,cs,A,E,ep)
def sign1(mode,reg,co,i,rng):
    x,Ks,K,L=reg;ctx,mu,D,U=co;w=[(rand(rng),rand(rng)) for j in range(2)];cs=tuple(rep(B,U[j],*w[j]) for j in range(2));Z=mul(x[i],D);rho=rand(rng);A=base(rho);E=mul(rho,D)
    k=rand(rng) if mode=='EP' else 0;ep=base(k) if mode=='EP' else b'';e=r1hash(mode,ctx,D,Ks[i],i,Z,cs,A,E,ep)
    return (i,Z,cs,A,E,(rho+e*x[i])%P,ep),(w,k)
def sem(m):return m[:3]+(m[6],)
def r1vf(mode,reg,co,m):
    x,Ks,K,L=reg;ctx,mu,D,U=co;i,Z,cs,A,E,t,ep=m
    if not 0<=i<len(x) or not 0<=t<P:return False
    if mode=='EP' and (ep==I or not lib.crypto_core_ristretto255_is_valid_point(ep)):return False
    e=r1hash(mode,ctx,D,Ks[i],i,Z,cs,A,E,ep)
    return base(t)==add(A,mul(e,Ks[i][0])) and mul(t,D)==add(E,mul(e,Z))
def derive(mode,reg,co,view):
    x,Ks,K,L=reg;ctx,mu,D,U=co;n=len(x)
    assert len(view)==n and all(m[0]==i for i,m in enumerate(view)) and all(r1vf(mode,reg,co,m) for m in view)
    b=hb('branch',gsum(mul(L[i],m[1]) for i,m in enumerate(view)))[0]&1
    c=hs('challenge',K,mu,psum(m[2][b] for m in view));v=hb('view',ctx,tuple(sem(m) for m in view)) if mode!='TS' else b''
    return v,b,c
def auth(mode,reg,co,m1,state,p,b,rng):
    x,Ks,K,L=reg;ctx,mu,D,U=co;i=m1[0];w,k=state;M=enc('r2',ctx,p)
    if mode=='SA':
        r,s=w[1-b];a,d=rand(rng),rand(rng);e=hs('auth',M,m1[2][1-b],rep(B,U[1-b],a,d));return e,(a+e*r)%P,(d+e*s)%P
    if mode in ('SH','EP'):
        k=x[i] if mode=='SH' else k;pk=Ks[i][0] if mode=='SH' else m1[6];a=rand(rng);e=hs('schnorr',M,pk,base(a));return e,(a+e*k)%P
    return ()
def av(mode,reg,co,m1,p,tag,b):
    x,Ks,K,L=reg;ctx,mu,D,U=co;i=m1[0];M=enc('r2',ctx,p)
    if not all(0<=a<P for a in tag):return False
    if mode=='SA':
        e,a,d=tag;cr=m1[2][1-b];return e==hs('auth',M,cr,pa(rep(B,U[1-b],a,d),pm(-e,cr)))
    if mode in ('SH','EP'):
        e,a=tag;pk=Ks[i][0] if mode=='SH' else m1[6];return e==hs('schnorr',M,pk,add(base(a),mul(-e,pk)))
    return True
def local(reg,co,view,p,der):
    x,Ks,K,L=reg;ctx,mu,D,U=co;i,v,b,c,z,y=p
    return (v,b,c)==der and rep(B,U[b],z,y)==pa(view[i][2][b],pm(c*L[i],Ks[i]))
def verify(reg,co,sg):
    x,Ks,K,L=reg;ctx,mu,D,U=co;b,c,z,y=sg
    return c==hs('challenge',K,mu,pa(rep(B,U[b],z,y),pm(-c,K)))
def judge(mode,reg,co,view,kind,a,b=None):
    if kind=='R1':return a[0] if a[0]==b[0] and sem(a)!=sem(b) and r1vf(mode,reg,co,a) and r1vf(mode,reg,co,b) else None
    der=derive(mode,reg,co,view);v,bit,c=der;p,t=a;i=p[0]
    if p[1]!=v or not av(mode,reg,co,view[i],p,t,bit):return None
    if kind=='invalid':return i if not local(reg,co,view,p,der) else None
    q,u=b;return i if p!=q and q[0]==i and q[1]==v and av(mode,reg,co,view[i],q,u,bit) else None

def run(mode,reg,sid,seed,fault):
    rng=random.Random(seed);n=len(reg[0]);start=time.perf_counter_ns();co=context(reg,sid)
    pairs=[sign1(mode,reg,co,i,rng) for i in range(n)];view=[a for a,w in pairs];states=[w for a,w in pairs];t1=time.perf_counter_ns();res=[]
    for i in range(n):
        v,b,c=derive(mode,reg,co,view);r,s=states[i][0][b];p=(i,v,b,c,(r+c*reg[3][i]*reg[0][i])%P,s);res.append((p,auth(mode,reg,co,view[i],states[i],p,b,rng)))
    t2=time.perf_counter_ns();d=derive(mode,reg,co,view);v,b,c=d
    assert all(av(mode,reg,co,view[i],p,t,b) and local(reg,co,view,p,d) for i,(p,t) in enumerate(res))
    sg=(b,c,sum(p[4] for p,t in res)%P,sum(p[5] for p,t in res)%P);assert verify(reg,co,sg);end=time.perf_counter_ns()
    times={'e2e':(end-start)/1e6,'r1':(t1-start)/1e6,'r2':(t2-t1)/1e6,'combine_verify':(end-t2)/1e6}
    if mode!='TS' and fault:
        i=seed%n;p,t=res[i];q=p[:4]+((p[4]+1)%P,p[5]);u=auth(mode,reg,co,view[i],states[i],q,b,rng);fake=(q,u)
        for name,args in [('invalid',('invalid',fake)),('R2',('R2',res[i],fake)),('R1',('R1',view[i],sign1(mode,reg,co,i,rng)[0]))]:
            st=time.perf_counter_ns();assert judge(mode,reg,co,view,*args)==i;times['judge_'+name]=(time.perf_counter_ns()-st)/1e6
        assert judge(mode,reg,co,view,'invalid',(q,t)) is None
        assert judge(mode,reg,co,view,'invalid',res[i]) is None
        assert judge(mode,reg,co,view,'R2',res[i],res[i]) is None
        assert judge(mode,reg,co,view,'R1',view[i],view[i]) is None
        assert not av(mode,reg,co,view[i],p,tuple((a+1)%P for a in t),b)
        assert not av(mode,reg,context(reg,hb('other',sid)),view[i],p,t,b)
        st=time.perf_counter_ns();tag=auth(mode,reg,co,view[i],states[i],p,b,rng);times['auth_gen']=(time.perf_counter_ns()-st)/1e6
        st=time.perf_counter_ns();assert av(mode,reg,co,view[i],p,tag,b);times['auth_verify']=(time.perf_counter_ns()-st)/1e6
    return times
if __name__=='__main__':
    sizes=[2,4,8,16,32,64];modes=['TS','SH','EP','SA'];reps=int(sys.argv[1]) if len(sys.argv)>1 else 10
    meta={'python':platform.python_version(),'platform':platform.platform(),'libsodium':lib.sodium_version_string().decode(),'sizes':sizes,'repetitions':reps,'warmups':2,'seed':20261130,'cpu':next(l.split(':',1)[1].strip() for l in open('/proc/cpuinfo') if l.startswith('model name')),'affinity':list(os.sched_getaffinity(0))};json.dump(meta,open('environment.json','w'),indent=2)
    with open('raw.csv','w',newline='') as f:
        out=csv.writer(f);out.writerow(['n','trial','mode','seed','metric','ms'])
        for n in sizes:
            for trial in range(-2,reps):
                seed=20261130+n*10000+trial;reg=setup(n,random.Random(seed));order=modes[:];random.Random(seed+999).shuffle(order)
                for mode in order:
                    vals=run(mode,reg,hb('session',n,seed),seed+7,trial>=0)
                    if trial>=0:
                        for k,v in vals.items():out.writerow([n,trial,mode,seed,k,v]);f.flush()
                print(n,trial,flush=True)
