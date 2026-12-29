// Measures the fixed rules on NPMAnalysis (github.com/lxyeternal/NPMAnalysis). Archives are read from git in memory.
//   node eval/measure-npmanalysis.js <clone> <eval/sets/npmanalysis.*.test.txt> <out.json>, then eval/ask-jev.js as usual
import { readFileSync, writeFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { readTarball } from '../src/scanner/tar.js';
import { inspectPackage } from '../src/scanner/package-rules.js';
import { jevState, viewFor } from '../src/scanner/jev-view.js';
import { ruleVerdict } from '../src/scanner/verdict.js';

const [clone, list, out] = process.argv.slice(2), rows=[];
for (const l of readFileSync(list,'utf8').split('\n').filter(Boolean)) {
  const i=l.indexOf(' '), oid=l.slice(0,i), path=l.slice(i+1), [, , n, version]=path.split('/');
  const gz=spawnSync('git',['-C',clone,'cat-file','blob',oid],{maxBuffer:1<<30}).stdout;
  try {
    const c=readTarball(gz);
    if(!c.files.has('package.json')) { rows.push({item:path,skip:'no package.json',n:c.files.size}); continue; }
    const pkg={name:n.replace('##','/'),version}; const r=inspectPackage(pkg,c);
    const pj=JSON.parse(c.files.get('package.json')); 
    rows.push({item:pkg.name+'@'+version,files:c.files.size,js:[...c.files.keys()].filter(f=>/\.[cm]?[jt]s$/.test(f)).length,scripts:pj.scripts??{},desc:pj.description,verdict:ruleVerdict(r.findings),findings:r.findings,state:jevState(pkg,viewFor(c,r),r.findings)});
  } catch(e){ rows.push({item:path,skip:e.message.slice(0,150)}); }
}
const d=rows.filter(r=>!r.skip), k=v=>d.filter(r=>r.verdict===v).length, s={};
for(const r of rows) if(r.skip) s[r.skip]=(s[r.skip]??0)+1;
console.log(list,d.length,'read; block',k('block'),'review',k('review'),'ok',k('ok'),'skips',s);
writeFileSync(out,JSON.stringify(rows));
