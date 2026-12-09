//! Reproducible research prototype of the signing and attribution equations.
//! This is not a hardened implementation or a proof of security.
use curve25519_dalek::{constants::RISTRETTO_BASEPOINT_POINT as G, ristretto::RistrettoPoint as Point, scalar::Scalar};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use sha2::{Digest, Sha256, Sha512};

pub type Pair = [Point; 2];
fn bytes_point(p: &Point) -> [u8; 32] { p.compress().to_bytes() }
fn bytes_pair(p: &Pair) -> Vec<u8> { [bytes_point(&p[0]).as_slice(), bytes_point(&p[1]).as_slice()].concat() }
fn bytes_scalar(s: &Scalar) -> [u8; 32] { s.to_bytes() }
fn encode(fields: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in fields { out.extend_from_slice(&(f.len() as u32).to_le_bytes()); out.extend_from_slice(f); }
    out
}
fn scalar_hash(tag: &[u8], fields: &[&[u8]]) -> Scalar {
    let mut h = Sha512::new(); h.update(encode(&[&[tag], fields].concat()));
    let digest: [u8; 64] = h.finalize().into(); Scalar::from_bytes_mod_order_wide(&digest)
}
fn digest(tag: &[u8], fields: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new(); h.update(encode(&[&[tag], fields].concat())); h.finalize().into()
}
fn hash_point(tag: &[u8], fields: &[&[u8]]) -> Point {
    let mut h = Sha512::new(); h.update(encode(&[&[tag], fields].concat()));
    let digest: [u8; 64] = h.finalize().into(); Point::from_uniform_bytes(&digest)
}
fn random_scalar(rng: &mut StdRng) -> Scalar {
    let mut b=[0u8;64]; rng.fill_bytes(&mut b); Scalar::from_bytes_mod_order_wide(&b)
}
pub fn base_pair() -> Pair { [G, hash_point(b"system-h", &[])] }
fn pair_add(a: &Pair, b: &Pair) -> Pair { [&a[0]+&b[0], &a[1]+&b[1]] }
fn pair_sub(a: &Pair, b: &Pair) -> Pair { [&a[0]-&b[0], &a[1]-&b[1]] }
fn pair_mul(s: Scalar, a: &Pair) -> Pair { [s*&a[0], s*&a[1]] }
fn represent(b: &Pair, u: &Pair, r: Scalar, s: Scalar) -> Pair { pair_add(&pair_mul(r,b), &pair_mul(s,u)) }
fn pair_sum(v: impl IntoIterator<Item=Pair>) -> Pair { v.into_iter().fold([Point::default();2], |a,b| pair_add(&a,&b)) }
fn point_sum(v: impl IntoIterator<Item=Point>) -> Point { v.into_iter().fold(Point::default(), |a,b| a+b) }

#[derive(Clone)]
pub struct Registry { pub shares: Vec<Scalar>, pub public_shares: Vec<Pair>, pub public_key: Pair, pub lagrange: Vec<Scalar> }
impl Registry {
    pub fn new(s: usize, rng: &mut StdRng) -> Self {
        assert!(s >= 2 && s+2 < 256);
        let n=s+2;
        let coeff: Vec<_>=(0..s).map(|_|random_scalar(rng)).collect();
        let b=base_pair();
        let shares: Vec<_>=(1..=n).map(|i| coeff.iter().rev().fold(Scalar::ZERO, |a,c| a*Scalar::from(i as u64)+c)).collect();
        let public_shares=shares.iter().map(|x|pair_mul(*x,&b)).collect();
        let public_key=pair_mul(coeff[0],&b);
        let lagrange=(1..=s).map(|i| {
            (1..=s).filter(|j|*j!=i).fold(Scalar::ONE, |a,j| a* (-Scalar::from(j as u64))* (Scalar::from(i as u64)-Scalar::from(j as u64)).invert())
        }).collect();
        Self{shares,public_shares,public_key,lagrange}
    }
}
#[derive(Clone)]
pub struct Context { pub sid:[u8;32], pub message:[u8;32], pub d:Point, pub u:[Pair;2], pub encoded:Vec<u8> }
impl Context {
    pub fn new(reg:&Registry,sid:[u8;32])->Self {
        let k=bytes_pair(&reg.public_key);let message=digest(b"message", &[&sid]);
        let d=hash_point(b"D", &[&k,&message]);
        let u=std::array::from_fn(|j| std::array::from_fn(|q| hash_point(b"U", &[&[j as u8],&[q as u8],&k,&message])));
        let mut fields=vec![b"v1".as_slice(), sid.as_slice(),message.as_slice(),k.as_slice()];
        let share_bytes:Vec<_>=reg.public_shares.iter().map(bytes_pair).collect();
        for z in &share_bytes {fields.push(z.as_slice());}
        let encoded=encode(&fields);
        Self{sid,message,d,u,encoded}
    }
}
#[derive(Clone,Copy,PartialEq,Eq)] pub enum Mode { TS, SA }
#[derive(Clone)]
pub struct R1 { pub i:usize, pub z:Point, pub commitments:[Pair;2], pub a:Point, pub e_point:Point, pub response:Scalar }
fn semantic(m:&R1)->Vec<u8> { encode(&[&(m.i as u32).to_le_bytes(),&bytes_point(&m.z),&bytes_pair(&m.commitments[0]),&bytes_pair(&m.commitments[1])]) }
fn r1_challenge(mode:Mode,reg:&Registry,ctx:&Context,m:&R1)->Scalar {
    let i=(m.i as u32).to_le_bytes(); let xi=bytes_point(&reg.public_shares[m.i][0]);
    let z=bytes_point(&m.z); let a=bytes_point(&m.a);let ep=bytes_point(&m.e_point);
    if mode==Mode::TS {scalar_hash(b"dleq-ts", &[&bytes_point(&G),&bytes_point(&ctx.d),&xi,&z,&a,&ep])}
    else {scalar_hash(b"dleq-sa", &[&ctx.encoded,&i,&bytes_point(&G),&bytes_point(&ctx.d),&xi,&z,&bytes_pair(&m.commitments[0]),&bytes_pair(&m.commitments[1]),&a,&ep])}
}
pub fn verify_r1(mode:Mode,reg:&Registry,ctx:&Context,m:&R1)->bool {
    if m.i>=reg.lagrange.len(){return false;}
    let e=r1_challenge(mode,reg,ctx,m);
    m.response*G==m.a+e*reg.public_shares[m.i][0] && m.response*ctx.d==m.e_point+e*m.z
}
pub struct State { mode:Mode, context:Vec<u8>, first:R1, openings:[(Scalar,Scalar);2], consumed:bool, cached:Option<R2>, view_key:Option<Vec<u8>> }
impl State {
    pub fn first(&self) -> &R1 { &self.first }
}
pub fn sign1(mode:Mode,reg:&Registry,ctx:&Context,i:usize,rng:&mut StdRng)->State {
    assert!(i < reg.lagrange.len(), "signer must belong to the fixed signing set");
    let openings=std::array::from_fn(|_|(random_scalar(rng),random_scalar(rng)));
    let b=base_pair();let commitments=std::array::from_fn(|j|represent(&b,&ctx.u[j],openings[j].0,openings[j].1));
    let rho=random_scalar(rng);
    let mut m=R1{i,z:reg.shares[i]*ctx.d,commitments,a:rho*G,e_point:rho*ctx.d,response:Scalar::ZERO};
    let e=r1_challenge(mode,reg,ctx,&m);m.response=rho+e*reg.shares[i];
    State{mode,context:ctx.encoded.clone(),first:m,openings,consumed:false,cached:None,view_key:None}
}
#[derive(Clone)] pub struct Derived {pub v:[u8;32],pub b:usize,pub c:Scalar}
pub fn derive(mode:Mode,reg:&Registry,ctx:&Context,view:&[R1])->Option<Derived>{
    if view.len()!=reg.lagrange.len() || !view.iter().enumerate().all(|(i,m)|m.i==i && verify_r1(mode,reg,ctx,m)){return None;}
    let z=point_sum(view.iter().enumerate().map(|(i,m)|reg.lagrange[i]*m.z));
    let b=(digest(b"branch", &[&bytes_point(&z)])[0]&1) as usize;
    let cs=pair_sum(view.iter().map(|m|m.commitments[b]));
    let c=scalar_hash(b"challenge", &[&bytes_pair(&reg.public_key),&ctx.message,&bytes_pair(&cs)]);
    let v=if mode==Mode::TS {[0u8;32]} else {
        let sem:Vec<_>=view.iter().map(semantic).collect();let mut f=vec![ctx.encoded.as_slice()];for s in &sem{f.push(s.as_slice());}
        digest(b"view", &f)
    };
    Some(Derived{v,b,c})
}
#[derive(Clone)] pub struct Auth {pub e:Scalar,pub alpha:Scalar,pub beta:Scalar}
#[derive(Clone)] pub struct R2 {pub i:usize,pub v:[u8;32],pub b:usize,pub c:Scalar,pub z:Scalar,pub y:Scalar,pub tag:Option<Auth>}
fn r2_message(ctx:&Context,m:&R2)->Vec<u8>{encode(&[b"r2",&ctx.encoded,&(m.i as u32).to_le_bytes(),&m.v,&[m.b as u8],&bytes_scalar(&m.c),&bytes_scalar(&m.z),&bytes_scalar(&m.y)])}
fn auth_challenge(ctx:&Context,m:&R2,cr:&Pair,w:&Pair)->Scalar{scalar_hash(b"auth", &[&r2_message(ctx,m),&bytes_pair(cr),&bytes_pair(w)])}
fn make_auth(ctx:&Context,m:&R2,cr:&Pair,u:&Pair,opening:(Scalar,Scalar),rng:&mut StdRng)->Auth {
    let (a,d)=(random_scalar(rng),random_scalar(rng));let w=represent(&base_pair(),u,a,d);
    let e=auth_challenge(ctx,m,cr,&w);
    Auth{e,alpha:a+e*opening.0,beta:d+e*opening.1}
}
pub fn verify_auth(ctx:&Context,m:&R2,cr:&Pair,u:&Pair)->bool{
    if m.b > 1 { return false; }
    let Some(tag)=&m.tag else{return false;};
    let w=pair_sub(&represent(&base_pair(),u,tag.alpha,tag.beta),&pair_mul(tag.e,cr));
    tag.e==auth_challenge(ctx,m,cr,&w)
}
pub fn sign2(mode:Mode,reg:&Registry,ctx:&Context,view:&[R1],state:&mut State,rng:&mut StdRng)->Option<R2>{
    if state.mode != mode || state.context != ctx.encoded { return None; }
    let key=encode(&view.iter().map(semantic).collect::<Vec<_>>().iter().map(Vec::as_slice).collect::<Vec<_>>());
    if state.consumed {
        let cached = state.cached.as_ref()?;
        // The cache key excludes proof randomness, so a retry still has to
        // present valid R1 proofs for these same semantic payloads.
        return (state.view_key.as_ref() == Some(&key)
            && view.iter().all(|m| verify_r1(mode, reg, ctx, m)))
            .then(|| cached.clone());
    }
    state.consumed=true;
    state.view_key=Some(key);
    let d=derive(mode,reg,ctx,view)?;
    let i=state.first.i;
    if semantic(&view[i])!=semantic(&state.first){return None;}
    let opening=state.openings[d.b];
    let mut m=R2{i,v:d.v,b:d.b,c:d.c,z:opening.0+d.c*reg.lagrange[i]*reg.shares[i],y:opening.1,tag:None};
    if mode==Mode::SA{m.tag=Some(make_auth(ctx,&m,&state.first.commitments[1-d.b],&ctx.u[1-d.b],state.openings[1-d.b],rng));}
    state.cached=Some(m.clone());Some(m)
}
pub fn verify_local(reg:&Registry,ctx:&Context,view:&[R1],m:&R2,d:&Derived)->bool{
    if m.i>=view.len() || m.v!=d.v || m.b!=d.b || m.c!=d.c{return false;}
    represent(&base_pair(),&ctx.u[d.b],m.z,m.y)==pair_add(&view[m.i].commitments[d.b],&pair_mul(d.c*reg.lagrange[m.i],&reg.public_shares[m.i]))
}
pub fn combine(mode:Mode,reg:&Registry,ctx:&Context,view:&[R1],responses:&[R2])->Option<(usize,Scalar,Scalar,Scalar)>{
    let d=derive(mode,reg,ctx,view)?;
    if responses.len()!=view.len(){return None;}
    for(i,m) in responses.iter().enumerate(){
        if i!=m.i || !verify_local(reg,ctx,view,m,&d){return None;}
        if mode==Mode::SA && !verify_auth(ctx,m,&view[i].commitments[1-d.b],&ctx.u[1-d.b]){return None;}
    }
    let z=responses.iter().map(|m|m.z).sum();let y=responses.iter().map(|m|m.y).sum();
    Some((d.b,d.c,z,y))
}
pub fn verify_final(reg:&Registry,ctx:&Context,sig:(usize,Scalar,Scalar,Scalar))->bool{
    let(b,c,z,y)=sig;if b>1{return false;}
    let cr=pair_sub(&represent(&base_pair(),&ctx.u[b],z,y),&pair_mul(c,&reg.public_key));
    c==scalar_hash(b"challenge", &[&bytes_pair(&reg.public_key),&ctx.message,&bytes_pair(&cr)])
}
pub fn judge_invalid(reg:&Registry,ctx:&Context,view:&[R1],m:&R2)->Option<usize>{
    let d=derive(Mode::SA,reg,ctx,view)?;
    if m.i>=view.len() || m.v!=d.v || !verify_auth(ctx,m,&view[m.i].commitments[1-d.b],&ctx.u[1-d.b]){return None;}
    if !verify_local(reg,ctx,view,m,&d){Some(m.i)}else{None}
}
pub fn judge_r1_conflict(reg:&Registry,ctx:&Context,a:&R1,b:&R1)->Option<usize>{
    if a.i==b.i && semantic(a)!=semantic(b) && verify_r1(Mode::SA,reg,ctx,a) && verify_r1(Mode::SA,reg,ctx,b){Some(a.i)}else{None}
}
pub fn judge_r2_conflict(reg:&Registry,ctx:&Context,view:&[R1],a:&R2,b:&R2)->Option<usize>{
    let d=derive(Mode::SA,reg,ctx,view)?;
    if a.i>=view.len() || a.i!=b.i || a.v!=d.v || b.v!=d.v || a.b!=d.b || b.b!=d.b || a.c!=d.c || b.c!=d.c{return None;}
    if a.z==b.z && a.y==b.y{return None;}
    let cr=&view[a.i].commitments[1-d.b];let u=&ctx.u[1-d.b];
    if verify_auth(ctx,a,cr,u) && verify_auth(ctx,b,cr,u){Some(a.i)}else{None}
}
pub fn judge_r2_conflict_views(reg:&Registry,ctx:&Context,view_a:&[R1],view_b:&[R1],a:&R2,b:&R2)->Option<usize>{
    let da=derive(Mode::SA,reg,ctx,view_a)?;
    let db=derive(Mode::SA,reg,ctx,view_b)?;
    if a.i>=view_a.len() || a.i>=view_b.len() || a.i!=b.i || da.b!=db.b {return None;}
    if semantic(&view_a[a.i])!=semantic(&view_b[a.i]) {return None;}
    if (a.v,a.b,a.c)!=(da.v,da.b,da.c) || (b.v,b.b,b.c)!=(db.v,db.b,db.c) {return None;}
    if (a.v,a.b,a.c,a.z,a.y)==(b.v,b.b,b.c,b.z,b.y) {return None;}
    let cr=&view_a[a.i].commitments[1-da.b];let u=&ctx.u[1-da.b];
    if verify_auth(ctx,a,cr,u) && verify_auth(ctx,b,cr,u){Some(a.i)}else{None}
}
pub fn rerandomize_invalid(reg:&Registry,ctx:&Context,view:&[R1],state:&State,m:&R2,rng:&mut StdRng)->R2{
    let d=derive(Mode::SA,reg,ctx,view).unwrap();
    let mut bad=m.clone();bad.z+=Scalar::ONE;bad.tag=None;
    bad.tag=Some(make_auth(ctx,&bad,&view[m.i].commitments[1-d.b],&ctx.u[1-d.b],state.openings[1-d.b],rng));bad
}
pub fn seeded(seed:u64)->StdRng{StdRng::seed_from_u64(seed)}
pub fn session_id(n:usize,trial:u64)->[u8;32]{digest(b"session", &[&(n as u32).to_le_bytes(),&trial.to_le_bytes()])}

/// Authentication baselines. SH uses the registered signing share for R2;
/// EP adds a one-time Schnorr public key bound by the R1 DLEQ proof.
#[derive(Clone,Copy,PartialEq,Eq)] pub enum Alternative { ShareKey, EphemeralKey }
#[derive(Clone)] pub struct AltR1 { pub core:R1, pub ephemeral_public:Option<Point> }
#[derive(Clone)] pub struct SchnorrAuth { pub announcement:Point, pub response:Scalar }
#[derive(Clone)] pub struct AltR2 { pub core:R2, pub auth:SchnorrAuth }
pub struct AltState {
    alternative:Alternative, first:AltR1, openings:[(Scalar,Scalar);2], ephemeral_secret:Option<Scalar>,
    context:Vec<u8>, consumed:bool, cached:Option<AltR2>, view_key:Option<Vec<u8>>,
}
impl AltState {
    pub fn first(&self) -> &AltR1 { &self.first }
}
fn alt_semantic(m:&AltR1)->Vec<u8>{
    let core=semantic(&m.core);
    match m.ephemeral_public {Some(p)=>encode(&[&core,&bytes_point(&p)]),None=>core}
}
fn alt_r1_challenge(alt:Alternative,reg:&Registry,ctx:&Context,m:&AltR1)->Scalar{
    if alt==Alternative::ShareKey{return r1_challenge(Mode::SA,reg,ctx,&m.core);}
    let Some(pk)=m.ephemeral_public else{return Scalar::ZERO;};
    let core=&m.core; let i=(core.i as u32).to_le_bytes();
    scalar_hash(b"dleq-ep", &[&ctx.encoded,&i,&bytes_point(&G),&bytes_point(&ctx.d),
        &bytes_point(&reg.public_shares[core.i][0]),&bytes_point(&core.z),
        &bytes_pair(&core.commitments[0]),&bytes_pair(&core.commitments[1]),
        &bytes_point(&pk),&bytes_point(&core.a),&bytes_point(&core.e_point)])
}
pub fn verify_alt_r1(alt:Alternative,reg:&Registry,ctx:&Context,m:&AltR1)->bool{
    if m.core.i>=reg.lagrange.len() || (alt==Alternative::EphemeralKey)!=m.ephemeral_public.is_some(){return false;}
    let e=alt_r1_challenge(alt,reg,ctx,m);let core=&m.core;
    core.response*G==core.a+e*reg.public_shares[core.i][0] && core.response*ctx.d==core.e_point+e*core.z
}
pub fn sign1_alt(alt:Alternative,reg:&Registry,ctx:&Context,i:usize,rng:&mut StdRng)->AltState{
    assert!(i < reg.lagrange.len(), "signer must belong to the fixed signing set");
    let openings=std::array::from_fn(|_|(random_scalar(rng),random_scalar(rng)));
    let b=base_pair();let commitments=std::array::from_fn(|j|represent(&b,&ctx.u[j],openings[j].0,openings[j].1));
    let ephemeral_secret=(alt==Alternative::EphemeralKey).then(||random_scalar(rng));
    let ephemeral_public=ephemeral_secret.map(|x|x*G);
    let rho=random_scalar(rng);
    let mut first=AltR1{core:R1{i,z:reg.shares[i]*ctx.d,commitments,a:rho*G,e_point:rho*ctx.d,response:Scalar::ZERO},ephemeral_public};
    let e=alt_r1_challenge(alt,reg,ctx,&first);first.core.response=rho+e*reg.shares[i];
    AltState{alternative:alt, first,openings,ephemeral_secret,context:ctx.encoded.clone(),consumed:false,cached:None,view_key:None}
}
pub fn derive_alt(alt:Alternative,reg:&Registry,ctx:&Context,view:&[AltR1])->Option<Derived>{
    if view.len()!=reg.lagrange.len() || !view.iter().enumerate().all(|(i,m)|m.core.i==i && verify_alt_r1(alt,reg,ctx,m)){return None;}
    let z=point_sum(view.iter().enumerate().map(|(i,m)|reg.lagrange[i]*m.core.z));
    let b=(digest(b"branch", &[&bytes_point(&z)])[0]&1) as usize;
    let cs=pair_sum(view.iter().map(|m|m.core.commitments[b]));
    let c=scalar_hash(b"challenge", &[&bytes_pair(&reg.public_key),&ctx.message,&bytes_pair(&cs)]);
    let sem:Vec<_>=view.iter().map(alt_semantic).collect();let mut f=vec![ctx.encoded.as_slice()];for x in &sem{f.push(x.as_slice());}
    let v=digest(b"view",&f);
    Some(Derived{v,b,c})
}
fn schnorr_challenge(alt:Alternative,ctx:&Context,m:&R2,pk:&Point,r:&Point)->Scalar{
    let tag=if alt==Alternative::ShareKey {b"schnorr-share".as_slice()}else{b"schnorr-ep".as_slice()};
    scalar_hash(tag,&[&r2_message(ctx,m),&bytes_point(pk),&bytes_point(r)])
}
fn schnorr_sign(alt:Alternative,ctx:&Context,m:&R2,secret:Scalar,rng:&mut StdRng)->SchnorrAuth{
    let nonce=random_scalar(rng);let announcement=nonce*G;let pk=secret*G;
    let e=schnorr_challenge(alt,ctx,m,&pk,&announcement);
    SchnorrAuth{announcement,response:nonce+e*secret}
}
pub fn verify_schnorr(alt:Alternative,ctx:&Context,m:&R2,auth:&SchnorrAuth,pk:&Point)->bool{
    if m.b > 1 { return false; }
    let e=schnorr_challenge(alt,ctx,m,pk,&auth.announcement);
    auth.response*G==auth.announcement+e*pk
}
pub fn sign2_alt(alt:Alternative,reg:&Registry,ctx:&Context,view:&[AltR1],state:&mut AltState,rng:&mut StdRng)->Option<AltR2>{
    if state.alternative!=alt || state.context!=ctx.encoded{return None;}
    let key=encode(&view.iter().map(alt_semantic).collect::<Vec<_>>().iter().map(Vec::as_slice).collect::<Vec<_>>());
    if state.consumed {
        let cached = state.cached.as_ref()?;
        return (state.view_key.as_ref() == Some(&key)
            && view.iter().all(|m| verify_alt_r1(alt, reg, ctx, m)))
            .then(|| cached.clone());
    }
    state.consumed=true;state.view_key=Some(key);
    let d=derive_alt(alt,reg,ctx,view)?;let i=state.first.core.i;
    if alt_semantic(&view[i])!=alt_semantic(&state.first){return None;}
    let opening=state.openings[d.b];
    let core=R2{i,v:d.v,b:d.b,c:d.c,z:opening.0+d.c*reg.lagrange[i]*reg.shares[i],y:opening.1,tag:None};
    let key=if alt==Alternative::ShareKey{reg.shares[i]}else{state.ephemeral_secret?};
    let m=AltR2{auth:schnorr_sign(alt,ctx,&core,key,rng),core};state.cached=Some(m.clone());Some(m)
}
fn alt_public_key(alt:Alternative,reg:&Registry,view:&[AltR1],i:usize)->Option<Point>{
    if alt==Alternative::ShareKey{Some(reg.public_shares.get(i)?[0])}else{view.get(i)?.ephemeral_public}
}
pub fn combine_alt(alt:Alternative,reg:&Registry,ctx:&Context,view:&[AltR1],responses:&[AltR2])->Option<(usize,Scalar,Scalar,Scalar)>{
    let d=derive_alt(alt,reg,ctx,view)?;if responses.len()!=view.len(){return None;}
    let core_view:Vec<_>=view.iter().map(|x|x.core.clone()).collect();
    for(i,m) in responses.iter().enumerate(){
        if m.core.i!=i || !verify_local(reg,ctx,&core_view,&m.core,&d) ||
           !verify_schnorr(alt,ctx,&m.core,&m.auth,&alt_public_key(alt,reg,view,i)?){return None;}
    }
    Some((d.b,d.c,responses.iter().map(|m|m.core.z).sum(),responses.iter().map(|m|m.core.y).sum()))
}
pub fn judge_invalid_alt(alt:Alternative,reg:&Registry,ctx:&Context,view:&[AltR1],m:&AltR2)->Option<usize>{
    let d=derive_alt(alt,reg,ctx,view)?;let i=m.core.i;
    if i>=view.len() || m.core.v!=d.v || !verify_schnorr(alt,ctx,&m.core,&m.auth,&alt_public_key(alt,reg,view,i)?){return None;}
    let core_view:Vec<_>=view.iter().map(|x|x.core.clone()).collect();
    (!verify_local(reg,ctx,&core_view,&m.core,&d)).then_some(i)
}
pub fn make_invalid_alt(alt:Alternative,reg:&Registry,ctx:&Context,view:&[AltR1],state:&AltState,m:&AltR2,rng:&mut StdRng)->AltR2{
    let mut core=m.core.clone();core.z+=Scalar::ONE;
    let i=core.i;let key=if alt==Alternative::ShareKey{reg.shares[i]}else{state.ephemeral_secret.expect("EP key")};
    assert_eq!(derive_alt(alt,reg,ctx,view).unwrap().v,core.v);
    let auth=schnorr_sign(alt,ctx,&core,key,rng);AltR2{core,auth}
}

#[cfg(test)]
mod regression_tests;

#[cfg(test)] mod tests {
    use super::*;
    fn fixture(n:usize)->(Registry,Context,StdRng){let mut rng=seeded(20261208+n as u64);let r=Registry::new(n,&mut rng);let c=Context::new(&r,session_id(n,0));(r,c,rng)}
    #[test] fn honest_signatures_all_sizes(){for n in [2,4,8,16]{for mode in [Mode::TS,Mode::SA]{let(r,c,mut rng)=fixture(n);let mut st:Vec<_>=(0..n).map(|i|sign1(mode,&r,&c,i,&mut rng)).collect();let view:Vec<_>=st.iter().map(|s|s.first.clone()).collect();let res:Vec<_>=st.iter_mut().map(|s|sign2(mode,&r,&c,&view,s,&mut rng).unwrap()).collect();let sig=combine(mode,&r,&c,&view,&res).unwrap();assert!(verify_final(&r,&c,sig));}}}
    #[test] fn attribution_and_tamper(){let(r,c,mut rng)=fixture(4);let mut st:Vec<_>=(0..4).map(|i|sign1(Mode::SA,&r,&c,i,&mut rng)).collect();let view:Vec<_>=st.iter().map(|s|s.first.clone()).collect();let res:Vec<_>=st.iter_mut().map(|s|sign2(Mode::SA,&r,&c,&view,s,&mut rng).unwrap()).collect();let bad=rerandomize_invalid(&r,&c,&view,&st[0],&res[0],&mut rng);assert_eq!(judge_invalid(&r,&c,&view,&bad),Some(0));assert_eq!(judge_r2_conflict(&r,&c,&view,&res[0],&bad),Some(0));let alt=sign1(Mode::SA,&r,&c,0,&mut rng).first;assert_eq!(judge_r1_conflict(&r,&c,&view[0],&alt),Some(0));let mut unauth=bad.clone();unauth.z+=Scalar::ONE;assert_eq!(judge_invalid(&r,&c,&view,&unauth),None);}
    #[test] fn view_binding_and_one_use(){let(r,c,mut rng)=fixture(4);let mut st:Vec<_>=(0..4).map(|i|sign1(Mode::SA,&r,&c,i,&mut rng)).collect();let view:Vec<_>=st.iter().map(|s|s.first.clone()).collect();let res=sign2(Mode::SA,&r,&c,&view,&mut st[0],&mut rng).unwrap();assert!(sign2(Mode::SA,&r,&c,&view,&mut st[0],&mut rng).is_some());let other_context=Context::new(&r,session_id(4,1));assert!(sign2(Mode::SA,&r,&other_context,&view,&mut st[0],&mut rng).is_none());let mut other=view.clone();other[1]=sign1(Mode::SA,&r,&c,1,&mut rng).first;assert_eq!(judge_invalid(&r,&c,&other,&res),None);assert!(sign2(Mode::SA,&r,&c,&other,&mut st[0],&mut rng).is_none());let mut failed=sign1(Mode::SA,&r,&c,0,&mut rng);assert!(sign2(Mode::SA,&r,&c,&view,&mut failed,&mut rng).is_none());assert!(sign2(Mode::SA,&r,&c,&view,&mut failed,&mut rng).is_none());}
    #[test] fn cross_view_equivocation_requires_same_credential(){
        let(r,c,mut rng)=fixture(4);
        let mut states:Vec<_>=(0..4).map(|i|sign1(Mode::SA,&r,&c,i,&mut rng)).collect();
        let view:Vec<_>=states.iter().map(|s|s.first.clone()).collect();
        let first=sign2(Mode::SA,&r,&c,&view,&mut states[0],&mut rng).unwrap();
        let mut other=view.clone();other[1]=sign1(Mode::SA,&r,&c,1,&mut rng).first;
        let d=derive(Mode::SA,&r,&c,&other).unwrap();assert_eq!(d.b,first.b);
        let mut second=first.clone();second.v=d.v;second.c=d.c;
        second.z=states[0].openings[d.b].0+d.c*r.lagrange[0]*r.shares[0];
        second.tag=Some(make_auth(&c,&second,&view[0].commitments[1-d.b],&c.u[1-d.b],states[0].openings[1-d.b],&mut rng));
        assert!(verify_local(&r,&c,&view,&first,&derive(Mode::SA,&r,&c,&view).unwrap()));
        assert!(verify_local(&r,&c,&other,&second,&d));
        assert_eq!(judge_r2_conflict_views(&r,&c,&view,&other,&first,&second),Some(0));
        assert_eq!(judge_r2_conflict(&r,&c,&view,&first,&second),None);
        other[0]=sign1(Mode::SA,&r,&c,0,&mut rng).first;
        assert_eq!(judge_r2_conflict_views(&r,&c,&view,&other,&first,&second),None);
    }
    #[test] fn alternative_honest_and_fault_evidence(){
        for n in [2,4,8,16]{for alt in [Alternative::ShareKey,Alternative::EphemeralKey]{
            let(r,c,mut rng)=fixture(n);
            let mut states:Vec<_>=(0..n).map(|i|sign1_alt(alt,&r,&c,i,&mut rng)).collect();
            let view:Vec<_>=states.iter().map(|s|s.first.clone()).collect();
            assert!(view.iter().all(|m|verify_alt_r1(alt,&r,&c,m)));
            let responses:Vec<_>=states.iter_mut().map(|s|sign2_alt(alt,&r,&c,&view,s,&mut rng).unwrap()).collect();
            let sig=combine_alt(alt,&r,&c,&view,&responses).unwrap();assert!(verify_final(&r,&c,sig));
            let bad=make_invalid_alt(alt,&r,&c,&view,&states[0],&responses[0],&mut rng);
            assert_eq!(judge_invalid_alt(alt,&r,&c,&view,&bad),Some(0));
            let mut unauth=bad.clone();unauth.core.z+=Scalar::ONE;
            assert_eq!(judge_invalid_alt(alt,&r,&c,&view,&unauth),None);
            let mut bad_view=view.clone();bad_view[1]=sign1_alt(alt,&r,&c,1,&mut rng).first;
            assert_eq!(judge_invalid_alt(alt,&r,&c,&bad_view,&bad),None);
            assert!(sign2_alt(alt,&r,&c,&bad_view,&mut states[0],&mut rng).is_none());
        }}
    }
    #[test] fn ephemeral_key_is_bound_in_r1(){
        let(r,c,mut rng)=fixture(4);
        let m=sign1_alt(Alternative::EphemeralKey,&r,&c,0,&mut rng).first;
        let mut tampered=m.clone();tampered.ephemeral_public=Some(G);
        assert!(!verify_alt_r1(Alternative::EphemeralKey,&r,&c,&tampered));
        assert!(!verify_alt_r1(Alternative::ShareKey,&r,&c,&m));
    }
}
