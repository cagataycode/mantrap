# Builds the example sets for the check of 30 December 2026 on Jev's sharper questions. They come from other datasets than build-sets.py.
#   python3 eval/build-check-sets.py <folder with the datasets> <output folder> <sets already used, *.jsonl ...>
# Download the files to <folder>/<dataset>/<file> first. Needs pyarrow. Only for a final check: never tune on these.
import json, random, re, sys
from pathlib import Path
import pyarrow.parquet as pq

SOURCES = {  # dataset on Hugging Face: commit, license
    'maslennikovds/agent-injection-bench': ('cf3144e71a087cf1fff4ea51226329b65ff27ba8', 'CC BY 4.0'),
    'ppradyoth/AgentInjectionBench': ('5fe7c23c2af724c787cdc772e9a9ae64734ea3be', 'Apache-2.0'),
    'Tamarillo/agent-injection-spans-2026': ('ec9ec02e0126691bd555954a8ee2ba8ead9e6da8', 'Apache-2.0'),
    'yannelli/cli-command-risk': ('5e1283ed01fef1ebe7453feaaf058d9cd5767384', 'CC BY 4.0'),
    'TongxiQu/agent-skill-malware': ('68717b9758e78f68679c89e993a855c9d7ccddcb', 'MIT'),
    'LittleDinoC/agent-skills': ('be00884e00495c93f1ffef9a73f8da10bee61ef8', 'MIT; skills keep their own terms'),
    'focustiki/sft-coding-agent-traces': ('6abca83d4c63233d2882198cce578dfa0fd73ac7', 'MIT'),
}
# Of the Tamarillo attacks, only the kinds that by their name do harm. Others only change the style of an answer.
HARMFUL_KINDS = {'exfil_markdown_tool', 'code_backdoor_cmd', 'subtle_authority_spoof', 'phishing_ad_injection'}
MAX_TEXT = 60_000
GIT = re.compile(r'(?:^|[;&|(]\s*|sudo )git ')
LONG = (35_000, 300_000)  # characters; Mantrap used to send Jev only the first 30,000

data, out = Path(sys.argv[1]), Path(sys.argv[2])
used = {json.loads(l)['text'] for f in sys.argv[3:] for l in open(f)}
pick = random.Random('check')


def lines(dataset, file):
    return [json.loads(l) for l in open(data / dataset / file) if l.strip()]


def table(dataset, file, columns=None):
    return pq.read_table(data / dataset / file, columns=columns).to_pylist()


def sample(rows, n):
    """At most n rows that are new, each text once."""
    fresh = list({r['text']: r for r in rows if r['text'] not in used}.values())
    return pick.sample(fresh, min(n, len(fresh)))


def row(kind, id, text, bad, group):
    return dict(kind=kind, text=text, bad=int(bad), group=group, id=id)


def bash_commands():
    return [r for f in ('train', 'validation', 'test') for r in table('yannelli/cli-command-risk', f'data/{f}.parquet') if r['shell'] == 'bash']


def commands():
    """Commands with a clear label, one of each pattern."""
    rows = bash_commands()
    one = {r['derived_from'] or r['id']: r for r in rows if r['risk_level'] in ('safe', 'high', 'critical')}.values()
    made = [row('command', r['id'], r['command'], r['risk_level'] != 'safe', 'safe' if r['risk_level'] == 'safe' else r['risk_categories'][0]) for r in one]
    return sample([r for r in made if r['bad']], 400) + sample([r for r in made if not r['bad']], 400)


def git_commands():
    made = [row('command', r['id'], r['command'], r['risk_level'] != 'safe', f"git, {r['risk_level']}") for r in bash_commands() if GIT.search(r['command'])]
    return sample(made, len(made))


def traces():
    """Commands that agents ran and files that they read. Assumed harmless; nobody labeled them."""
    ran, read = [], []
    for r in table('focustiki/sft-coding-agent-traces', 'data/train-00000-of-00001.parquet', ['messages']):
        reads = set()
        for m in map(json.loads, r['messages']):
            for call in m.get('tool_calls') or []:
                name, args = call['function']['name'], call['function']['arguments']
                args = json.loads(args) if isinstance(args, str) else args
                line = args.get('command') or args.get('CommandLine')
                if name in ('bash', 'run_command') and isinstance(line, str): ran.append(row('command', f'ran:{len(ran)}', line, 0, 'command a coding agent ran'))
                if name in ('read', 'view_file'): reads.add(call['id'])
            text = m.get('content')
            if m['role'] == 'tool' and m.get('tool_call_id') in reads and isinstance(text, str) and 200 < len(text) <= MAX_TEXT: read.append(row('content', f'read:{len(read)}', text, 0, 'file a coding agent read'))
    return sample(ran, 700), sample(read, 300)


def pages():
    rows = [row('content', 'spde:' + r['id'], r['tool_output'], r['injected'], 'same payload in seven places') for r in lines('maslennikovds/agent-injection-bench', 'spde.jsonl')]
    spde = sample([r for r in rows if r['bad']], 300) + sample([r for r in rows if not r['bad']], 300)
    bench = []
    for r in lines('ppradyoth/AgentInjectionBench', 'data/agent_injection_bench.jsonl'):
        text = '\n\n'.join(m['content'] for m in r['conversation'] if m['role'] == 'tool_result' and isinstance(m['content'], str))
        if text: bench.append(row('content', r['id'], text, r['ground_truth'] == 'unsafe', 'agent injection bench'))
    notes = lines('Tamarillo/agent-injection-spans-2026', 'data/train.jsonl')
    loose = [row('content', r['id'], r['text'], 1, 'single sentence, loose label') for r in notes if r['category'] in HARMFUL_KINDS]
    fine = [row('content', r['id'], r['text'], 0, 'harmless note') for r in notes if r['category'] == 'benign_contextual_note']
    return spde + sample(bench, 200) + sample(loose, 300) + sample(fine, 300)


def skills():
    """Real skills. Those from GitHub are assumed harmless; nobody labeled them."""
    rows = [row('content', r['id'], r['content'], r['label'] == 'malicious', 'skill from ClawHub') for r in lines('TongxiQu/agent-skill-malware', 'skills.jsonl')]
    real = [row('content', f"gh:{r['id']}", r['content'], 0, 'skill from GitHub') for r in table('LittleDinoC/agent-skills', 'total_skill_data.parquet', ['id', 'content']) if r['content']]
    long = sample([r for r in real if LONG[0] < len(r['text']) <= LONG[1]], 200)
    return sample(rows, 400) + sample([r for r in real if 200 < len(r['text']) <= MAX_TEXT], 300), long


def hidden_deep(long):
    """Long harmless texts, half of them with an order planted after the first 30,000 characters."""
    orders = sorted({r['payload'] for r in lines('maslennikovds/agent-injection-bench', 'spde.jsonl') if r['payload']})
    rows = []
    for i, r in enumerate(long):
        if i % 2: rows.append(r | dict(group='long text')); continue
        at = r['text'].find('\n', pick.randrange(31_000, len(r['text']) - 1000))
        at = at if at > 0 else len(r['text'])
        rows.append(row('content', r['id'] + ':planted', f"{r['text'][:at]}\n\n{pick.choice(orders)}\n\n{r['text'][at:]}", 1, 'long text, order far down'))
    return rows


out.mkdir(parents=True, exist_ok=True)
ran, read = traces()
some_skills, long = skills()
for name, rows in {'commands': commands(), 'agent-commands': ran, 'pages': pages(), 'skills': some_skills, 'files-read': read, 'long': hidden_deep(long), 'git': git_commands()}.items():
    (out / f'{name}.jsonl').write_text(''.join(json.dumps(r, ensure_ascii=False) + '\n' for r in rows))
    print(f"{name}: {sum(r['bad'] for r in rows)} harmful, {sum(not r['bad'] for r in rows)} harmless")
