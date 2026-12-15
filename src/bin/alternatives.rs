use earpick_sa_experiment::*;
use std::{fs::{File,read_to_string,write},io::{BufWriter,Write},process::Command,time::Instant};

#[derive(Clone,Copy)] enum BenchMode { TS,SA,SH,EP }
impl BenchMode {
    fn label(self)->&'static str {match self{Self::TS=>"TS",Self::SA=>"SA",Self::SH=>"SH",Self::EP=>"EP"}}
}
fn main()->std::io::Result<()> {
    let args:Vec<String>=std::env::args().collect();
    let reps:usize=args.get(1).and_then(|x|x.parse().ok()).unwrap_or(10);
    let path=args.get(2).map(String::as_str).unwrap_or("data/raw_auth_comparison.csv");
    if let Some(dir) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let compiler=Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).arg("--version").output().ok()
        .map(|o|String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(||"unknown".into());
    let cpu=read_to_string("/proc/cpuinfo").ok().and_then(|s|s.lines().find(|l|l.starts_with("model name")).map(str::to_owned)).unwrap_or_else(||"unknown".into());
    write(format!("{path}.environment.txt"),format!("compiler={compiler}\nos={}\narch={}\n{cpu}\nrepetitions={reps}\nwarmups=5\nseed_base=20261208\nmode_order=rotating_by_trial\nnetwork=excluded\nkey_generation=excluded\nparallelism=serial\n",std::env::consts::OS,std::env::consts::ARCH))?;
    let mut file=BufWriter::new(File::create(path)?);
    writeln!(file,"n,trial,mode,order,seed,metric,ms")?;
    for n in [2,4,8,16,32,64] {
        for trial in -5isize..reps as isize {
            let modes=[BenchMode::TS,BenchMode::SA,BenchMode::SH,BenchMode::EP];
            for order in 0..4 {
                let mode=modes[(order+(trial+5) as usize)%4];
                let seed=20261208+n as u64*10000+(trial+5) as u64;
                let mut rng=seeded(seed);let reg=Registry::new(n,&mut rng);
                let ctx=Context::new(&reg,session_id(n,(trial+5) as u64));
                let start=Instant::now();
                let (r1,r2,end,judge)=match mode {
                    BenchMode::TS|BenchMode::SA=>{
                        let m=if matches!(mode,BenchMode::TS){Mode::TS}else{Mode::SA};
                        let mut st:Vec<_>=(0..n).map(|i|sign1(m,&reg,&ctx,i,&mut rng)).collect();
                        let r1=start.elapsed().as_secs_f64()*1000.;
                        let view:Vec<_>=st.iter().map(|x|x.first().clone()).collect();
                        let res:Vec<_>=st.iter_mut().map(|x|sign2(m,&reg,&ctx,&view,x,&mut rng).expect("sign2")).collect();
                        let r2=start.elapsed().as_secs_f64()*1000.-r1;
                        let sig=combine(m,&reg,&ctx,&view,&res).expect("combine");assert!(verify_final(&reg,&ctx,sig));
                        let end=start.elapsed().as_secs_f64()*1000.;
                        let judge=if matches!(mode,BenchMode::SA){
                            let bad=rerandomize_invalid(&reg,&ctx,&view,&st[0],&res[0],&mut rng);
                            let s=Instant::now();assert_eq!(judge_invalid(&reg,&ctx,&view,&bad),Some(0));
                            Some(s.elapsed().as_secs_f64()*1000.)
                        }else{None};(r1,r2,end,judge)
                    }
                    BenchMode::SH|BenchMode::EP=>{
                        let a=if matches!(mode,BenchMode::SH){Alternative::ShareKey}else{Alternative::EphemeralKey};
                        let mut st:Vec<_>=(0..n).map(|i|sign1_alt(a,&reg,&ctx,i,&mut rng)).collect();
                        let r1=start.elapsed().as_secs_f64()*1000.;
                        let view:Vec<_>=st.iter().map(|x|x.first().clone()).collect();
                        let res:Vec<_>=st.iter_mut().map(|x|sign2_alt(a,&reg,&ctx,&view,x,&mut rng).expect("sign2_alt")).collect();
                        let r2=start.elapsed().as_secs_f64()*1000.-r1;
                        let sig=combine_alt(a,&reg,&ctx,&view,&res).expect("combine_alt");assert!(verify_final(&reg,&ctx,sig));
                        let end=start.elapsed().as_secs_f64()*1000.;
                        let bad=make_invalid_alt(a,&reg,&ctx,&view,&st[0],&res[0],&mut rng);
                        let s=Instant::now();assert_eq!(judge_invalid_alt(a,&reg,&ctx,&view,&bad),Some(0));
                        (r1,r2,end,Some(s.elapsed().as_secs_f64()*1000.))
                    }
                };
                if trial>=0 {
                    for (metric,ms) in [("r1",r1),("r2",r2),("combine_verify",end-r1-r2),("e2e",end)]{
                        writeln!(file,"{n},{trial},{},{order},{seed},{metric},{ms:.6}",mode.label())?;
                    }
                    if let Some(ms)=judge{writeln!(file,"{n},{trial},{},{order},{seed},judge_invalid,{ms:.6}",mode.label())?;}
                }
            }
        }
        file.flush()?;eprintln!("completed n={n}");
    }
    Ok(())
}
