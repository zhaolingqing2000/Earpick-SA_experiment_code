from bench import *
from wire import r1,r2,parse1,parse2,sig
from collections import Counter
cnt=Counter()
def ck(k,v):assert v,k;cnt[k]+=1
for trial in range(32):
    rng=random.Random(202601+trial);reg=setup(4,rng);co=context(reg,hb('ablation',trial));pairs=[sign1('SA',reg,co,i,rng) for i in range(4)];view=[m for m,w in pairs];d=derive('SA',reg,co,view);v,b,c=d;i=trial%4;j=(i+1)%4;m,w=pairs[i];rr,ss=w[0][b];p=(i,v,b,c,(rr+c*reg[3][i]*reg[0][i])%P,ss)

    def msg(q):return enc('r2-no-view',co[0],q[:1]+q[2:])
    a,f=rand(rng),rand(rng);r,s=w[0][1-b];U=co[3][1-b];cr=m[2][1-b];e=hs('auth',msg(p),cr,rep(B,U,a,f));t=(e,(a+e*r)%P,(f+e*s)%P)
    alt=view[:];alt[j]=sign1('SA',reg,co,j,rng)[0];dv=derive('SA',reg,co,alt);q=(i,dv[0],*p[2:]);ee,aa,bb=t
    accepted=ee==hs('auth',msg(q),cr,pa(rep(B,U,aa,bb),pm(-ee,cr)))
    ck('no-view ablation enables false attribution',accepted and not local(reg,co,alt,q,dv))
    full=auth('SA',reg,co,m,w,p,b,rng);ck('full authentication rejects rewritten view',judge('SA',reg,co,alt,'invalid',(q,full)) is None)
    for mode in ['TS','SH','EP','SA']:
        mp,wp=sign1(mode,reg,co,i,rng);raw=r1(mode,mp);ck('R1 wire round trip',parse1(mode,raw,4)==mp and len(raw)==(292 if mode=='EP' else 260))
        pp=(i,v,b,c,p[4],p[5]);tp=auth(mode,reg,co,mp,wp,pp,b,rng);raw=r2(mode,(pp,tp));decoded=parse2(mode,raw,4);ck('R2 wire round trip',decoded==(pp[4:] if mode=='TS' else (pp,tp)) and len(raw)=={'TS':64,'SH':197,'EP':197,'SA':229}[mode])
        try:parse1(mode,r1(mode,mp)[:-1],4);ok=False
        except ValueError:ok=True
        ck('truncated R1 rejected',ok)
        try:parse2(mode,raw[:-1],4);ok=False
        except ValueError:ok=True
        ck('truncated R2 rejected',ok)
    ck('signature length',len(sig((b,c,p[4],p[5])))==97)
json.dump(dict(cnt),open('ablation.json','w'),indent=2);print(json.dumps(dict(cnt),indent=2))
