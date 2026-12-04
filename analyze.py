"""Recompute all reported timing summaries and LaTeX tables from raw.csv."""
import csv, json, math, statistics as st
from collections import defaultdict
from pathlib import Path
ROOT=Path(__file__).resolve().parent
sizes=[2,4,8,16,32,64]; modes=['TS','SH','EP','SA']; D=defaultdict(dict)
for row in csv.DictReader((ROOT/'raw.csv').open()):
    k=(int(row['n']),row['mode'],row['metric']); t=int(row['trial'])
    assert t not in D[k]; D[k][t]=float(row['ms'])
assert sum(map(len,D.values()))==1860
for k,v in D.items(): assert set(v)==set(range(10)), k
stats={f'{n}-{mode}-{metric}':{'mean':st.mean(v.values()),'sd':st.stdev(v.values()),'n':len(v)} for (n,mode,metric),v in D.items()}
paired={}
for n in sizes:
    a=D[n,'SA','e2e']
    for mode in modes[:-1]:
        b=D[n,mode,'e2e']; d=[a[i]-b[i] for i in range(10)]
        mean=st.mean(d); half=2.262157162798205*st.stdev(d)/math.sqrt(10)
        paired[f'{n}-SA-{mode}']={'mean':mean,'lower':mean-half,'upper':mean+half,'n':10}
(ROOT/'analysis_12p.json').write_text(json.dumps({'timing':stats,'paired':paired},indent=2)+'\n')
def fmt(n,m,metric,dp=2):
    k=stats[f'{n}-{m}-{metric}']; return f"${k['mean']:.{dp}f} \\pm {k['sd']:.{dp}f}$"
def line(parts):return ' & '.join(map(str,parts))+r' \\'
sections=[]
sections.append('% End-to-end')
for n in sizes: sections.append(line([n]+[fmt(n,m,'e2e') for m in modes]))
sections.append('% Paired end-to-end differences')
for n in sizes:
    row=[n]
    for m in modes[:-1]:
        a=paired[f'{n}-SA-{m}'];row.append(f"${a['mean']:.2f}$ [{a['lower']:.2f}, {a['upper']:.2f}]")
    sections.append(line(row))
sections.append('% SA phases')
for n in sizes: sections.append(line([n]+[fmt(n,'SA',m) for m in ['r1','r2','combine_verify']]))
sections.append('% Authentication microbenchmarks')
for n in [2,64]:
    for m in modes[1:]:sections.append(line([n,m,fmt(n,m,'auth_gen',3),fmt(n,m,'auth_verify',3)]))
sections.append('% SA judge')
for n in sizes:sections.append(line([n]+[fmt(n,'SA',m) for m in ['judge_R1','judge_R2','judge_invalid']]))
sections.append('% Cross-design invalid-R2 judge')
for n in sizes:sections.append(line([n]+[fmt(n,m,'judge_invalid') for m in modes[1:]]))
(ROOT/'table_rows_12p.tex').write_text('\n'.join(sections)+'\n')
print('Validated 1860 records; wrote analysis_12p.json and table_rows_12p.tex.')
