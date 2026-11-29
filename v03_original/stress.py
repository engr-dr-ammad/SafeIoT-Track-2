import pathlib,tempfile,random,hashlib,json,os,subprocess as sp,re,time,statistics
from run import save
ROOT=pathlib.Path(__file__).parent; SRC=ROOT/'src'
def run(a,**kw):return sp.run(a,check=True,capture_output=True,text=True,timeout=20,**kw)
def main():
 rng=random.Random(20261128); fixtures=[]
 # Deterministic design set, not externally authored or held-out. Truth computed from input pairs before execution.
 for i in range(60):
  n=20; pairs=[]
  for j in range(n):
   if i%3 and j and rng.random()<(.15 if i%3==1 else .45): k,v=rng.choice(pairs)
   else: k,v=(rng.randrange(1,9),i*100+j)
   pairs.append((k,v))
  fixtures.append({'id':f'generated-{i:02d}','ops':[[k,v,rng.randrange(2**32),5 if j%3==0 else 0] for j,(k,v) in enumerate(pairs)],'expected_events':len(pairs)-len(set(pairs)),'expected_ops':n})
 controls=[{'id':f'unsupported-mode-{m}','ops':[[1,1,1,m],[1,1,2,m]],'expected_events':None,'expected_ops':0} for m in (1,2,3,4)]
 save('stress_design.json',fixtures+controls); design_hash=hashlib.sha256((ROOT/'results/stress_design.json').read_bytes()).hexdigest();rows=[]
 with tempfile.TemporaryDirectory() as tmp:
  t=pathlib.Path(tmp); exe=t/'stress'; so=t/'monitor.so';run(['gcc','-O2',str(SRC/'stress.c'),'-o',str(exe),'-lcrypto']);run(['gcc','-O2','-shared','-fPIC',str(SRC/'monitor.c'),'-o',str(so),'-ldl','-lcrypto']);env=dict(os.environ,LD_PRELOAD=str(so));binary_sha=hashlib.sha256(exe.read_bytes()).hexdigest()
  for f in fixtures+controls:
   data=''.join(' '.join(map(str,x))+'\n' for x in f['ops']);a=run([str(exe)],input=data);b=run([str(exe)],input=data,env=env);tokens=re.findall(r'^CV_GCM_COMPLETE ([0-9a-f]{64})$',b.stderr,re.M);warnings=[x for x in b.stderr.splitlines() if not x.startswith('CV_GCM_COMPLETE ')];rows.append({'id':f['id'],'expected_events':f['expected_events'],'expected_ops':f['expected_ops'],'observed_events':len(tokens)-len(set(tokens)),'observed_ops':len(tokens),'coverage_warnings':warnings,'same_output':a.stdout==b.stdout,'output':b.stdout,'raw_monitor_log':b.stderr})
  # Paired time measurements, warm-up then alternating order; includes process creation and logging.
  data=''.join(f'1 {j} {j} 0\n' for j in range(10000));samples=[]
  run([str(exe)],input=data);run([str(exe)],input=data,env=env)
  for i in range(7):
   timing={}
   for label in (['bare','monitor'] if i%2==0 else ['monitor','bare']):
    start=time.perf_counter();r=run([str(exe)],input=data,**({'env':env} if label=='monitor' else {}));timing[label]=time.perf_counter()-start
    if label=='monitor':assert len(re.findall(r'^CV_GCM_COMPLETE ',r.stderr,re.M))==10000
   samples.append(timing)
 supported=rows[:len(fixtures)];controlrows=rows[len(fixtures):];summary={'design_sha256':design_hash,'binary_sha256':binary_sha,'workloads':len(supported),'operations':sum(x['observed_ops'] for x in supported),'expected_events':sum(x['expected_events'] for x in supported),'observed_events':sum(x['observed_events'] for x in supported),'exact_workloads':sum(x['expected_events']==x['observed_events'] and x['expected_ops']==x['observed_ops'] and not x['coverage_warnings'] for x in supported),'output_equal':sum(x['same_output'] for x in rows),'controls':len(controlrows),'controls_flagged':sum(bool(x['coverage_warnings']) and x['observed_ops']==0 for x in controlrows),'timing_pairs_seconds':samples,'median_bare_seconds':statistics.median(x['bare'] for x in samples),'median_monitor_seconds':statistics.median(x['monitor'] for x in samples),'median_paired_ratio':statistics.median(x['monitor']/x['bare'] for x in samples)};save('stress_results.json',rows);save('stress_summary.json',summary);print(json.dumps(summary,indent=2))
if __name__=='__main__':main()
