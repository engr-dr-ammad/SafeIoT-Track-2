import gzip,json,pathlib,re,subprocess,tempfile,shutil
ROOT=pathlib.Path(__file__).resolve().parent
SRC=ROOT/'src';OUT=ROOT/'results'
truth=json.loads((SRC/'presence_truth.json').read_text())
markers={i:re.search(r'ASSET:([A-Z0-9-]+)',line).group(1) for i,line in enumerate((SRC/'presence.c').read_text().splitlines(),1) if 'ASSET:' in line}
with tempfile.TemporaryDirectory() as tmp:
 t=pathlib.Path(tmp);shutil.copy(SRC/'presence.c',t/'presence.c')
 def run(args):return subprocess.run(args,cwd=t,text=True,capture_output=True,check=True).stdout
 run(['gcc','-O0','--coverage','presence.c','-lcrypto','-o','presence'])
 syms=run(['nm','-D','presence']);(OUT/'presence_symbols.txt').write_text(syms)
 mapping={'EVP_md5':'MD5','EVP_sha256':'SHA-256','EVP_sha512':'SHA-512'}
 present=sorted(v for k,v in mapping.items() if re.search(r'\b'+k+r'@',syms))
 results=[]
 for mode in ('standard','extended'):
  for f in t.glob('*.gcda'):f.unlink()
  run(['./presence',mode]);run(['gcov','-j','presence.c'])
  with gzip.open(t/'presence.gcov.json.gz','rt') as f:cov=json.load(f)
  (OUT/f'coverage_{mode}.json').write_text(json.dumps(cov,indent=2)+'\n')
  lines={x['line_number']:x['count'] for file in cov['files'] if file['file'].endswith('presence.c') for x in file['lines']}
  observed=sorted(asset for line,asset in markers.items() if lines.get(line,0)>0)
  results.append({'mode':mode,'compiled_symbol_candidates':present,'executed_call_site_lines':observed,'expected_present':truth['present'],'expected_executed':truth[mode],'asset_line_counts':{asset:lines.get(line,0) for line,asset in markers.items()},'present_match':present==sorted(truth['present']),'execution_match':observed==sorted(truth[mode])})
 print(json.dumps(results,indent=2));(OUT/'presence.json').write_text(json.dumps(results,indent=2)+'\n')
