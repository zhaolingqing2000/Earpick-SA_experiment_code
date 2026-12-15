use earpick_sa_experiment::*;
use std::{fs::{File,read_to_string,write},io::{Write,BufWriter},time::Instant,process::Command};
fn main()->std::io::Result<()> {
    let args:Vec<String>=std::env::args().collect();
    let reps:usize=args.get(1).and_then(|x|x.parse().ok()).unwrap_or(10);
    let path=args.get(2).map(String::as_str).unwrap_or("raw_rust.csv");
    if let Some(dir) = std::path::Path::new(path).parent() {
        std::fs::create_dir_all(dir)?;
    }
    let compiler=Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into())).arg("--version").output().ok().map(|o|String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_else(||"unknown".into());
    let cpu=read_to_string("/proc/cpuinfo").ok().and_then(|s|s.lines().find(|l|l.starts_with("model name")).map(str::to_owned)).unwrap_or_else(||"unknown".into());
    write(format!("{path}.environment.txt"),format!("compiler={compiler}\nos={}\narch={}\n{cpu}\nrepetitions={reps}\nwarmups=5\nseed_base=20261208\nmode_order=alternating_by_trial\nnetwork=excluded\nkey_generation=excluded\n",std::env::consts::OS,std::env::consts::ARCH))?;
    let mut file=BufWriter::new(File::create(path)?);
    writeln!(file,"n,trial,mode,order,seed,metric,ms")?;
    for n in [2,4,8,16,32,64] {
        for trial in -5isize..reps as isize {
            let modes=if (trial+5)%2==0 {[Mode::TS,Mode::SA]}else{[Mode::SA,Mode::TS]};
            for (order,mode) in modes.into_iter().enumerate() {
                let seed=20261208+n as u64*10000+(trial+5) as u64;
                let mut rng=seeded(seed);let reg=Registry::new(n,&mut rng);let ctx=Context::new(&reg,session_id(n,(trial+5) as u64));
                let start=Instant::now();
                let mut states:Vec<_>=(0..n).map(|i|sign1(mode,&reg,&ctx,i,&mut rng)).collect();
                let r1=start.elapsed().as_secs_f64()*1000.;
                let view:Vec<_>=states.iter().map(|s|s.first().clone()).collect();
                let responses:Vec<_>=states.iter_mut().map(|s|sign2(mode,&reg,&ctx,&view,s,&mut rng).expect("sign2")).collect();
                let r2=start.elapsed().as_secs_f64()*1000.-r1;
                let sig=combine(mode,&reg,&ctx,&view,&responses).expect("combine");assert!(verify_final(&reg,&ctx,sig));
                let end=start.elapsed().as_secs_f64()*1000.;
                let label=if mode==Mode::TS{"TS"}else{"SA"};
                if trial>=0 {for (metric,ms) in [("r1",r1),("r2",r2),("combine_verify",end-r1-r2),("e2e",end)] {writeln!(file,"{n},{trial},{label},{order},{seed},{metric},{ms:.6}")?;}}
                if mode==Mode::SA {
                    let bad=rerandomize_invalid(&reg,&ctx,&view,&states[0],&responses[0],&mut rng);
                    let s=Instant::now();assert_eq!(judge_invalid(&reg,&ctx,&view,&bad),Some(0));
                    if trial>=0 {writeln!(file,"{n},{trial},SA,{order},{seed},judge_invalid,{:.6}",s.elapsed().as_secs_f64()*1000.)?;}
                }
            }
        }
        file.flush()?;eprintln!("completed n={n}");
    }
    Ok(())
}
