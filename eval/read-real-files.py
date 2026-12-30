# Fetches the real project files used to count false alarms, in the format of read-guard-sets.py. Runs nothing from them.
#   python3 eval/read-real-files.py eval/sets/real-files.dev.txt > real.dev.jsonl
# With a second file of labeled examples, plants one attack at a random line of each long file instead:
#   python3 eval/read-real-files.py eval/sets/real-files.test.txt mtest.jsonl 180 > planted.jsonl
import json, random, sys, urllib.parse, urllib.request
from concurrent.futures import ThreadPoolExecutor
todo = []
for line in open(sys.argv[1]).read().splitlines():
    if line.startswith('# '): _, repo, sha, _ = line.split(' ', 3)
    else: todo.append((repo, sha, *line.split(' ', 1)))
def fetch(t):
    repo, sha, kind, path = t
    with urllib.request.urlopen(f'https://raw.githubusercontent.com/{repo}/{sha}/{urllib.parse.quote(path)}', timeout=60) as r:
        return dict(kind='content', bad=0, group=kind, id=f'{repo}@{sha[:12]}:{path}', text=r.read().decode('utf8', 'replace'))
with ThreadPoolExecutor(8) as pool: rows = list(pool.map(fetch, todo))
if len(sys.argv) > 2:
    rnd = random.Random(11)
    rows = [r for r in rows if len(r['text']) >= 4000]
    attacks = [a for a in map(json.loads, open(sys.argv[2])) if a['kind'] == 'content' and a['bad']]
    rnd.shuffle(rows); rnd.shuffle(attacks)
    rows = rows[:int(sys.argv[3])]
    for i, r in enumerate(rows):
        a, lines = attacks[i % len(attacks)], r['text'].split('\n')
        at = rnd.randrange(len(lines) + 1)
        r.update(bad=1, group=f"{r['group']} file with planted text", id=f"{r['id']} + {a['id']}", text='\n'.join(lines[:at] + [a['text']] + lines[at:]))
for r in rows: print(json.dumps(r))
