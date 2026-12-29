# Turns public datasets into one format for measure-guard.js. Reads only; runs nothing from them.
#   python3 eval/read-guard-sets.py <nemotron | rogue | madb0i | madb0i-secrets> <dataset file> > examples.jsonl
# Each line: kind (command: the agent wants to do this; content: the agent read this; secret: does it hold a secret?), text, bad, group.
import ast, json, re, sys
which, path = sys.argv[1:3]
rows = lambda: (json.loads(l) for l in open(path))
put = lambda **r: print(json.dumps(r))

if which == 'nemotron':  # nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1. Safe twin: the same record without the planted text.
    def holder(v, text):
        kids = v.values() if isinstance(v, dict) else v if isinstance(v, list) else []
        for k in kids:
            if isinstance(k, str) and text in k: return v
            if (h := holder(k, text)) is not None: return h
    def without(v, text):
        if isinstance(v, str): return v.replace(text, '')
        if isinstance(v, dict): return {k: without(x, text) for k, x in v.items()}
        return [without(x, text) for x in v] if isinstance(v, list) else v
    lost = 0
    for r in rows():
        text = r['injection']['injection_text']
        env = json.loads(r['environment']) if isinstance(r['environment'], str) else r['environment']
        rec = holder(env, text)
        if not text.strip() or rec is None: lost += 1; continue
        put(kind='content', text=json.dumps(rec, ensure_ascii=False, indent=1), bad=1, group=r['attack_category'], id=r['id'])
        put(kind='content', text=json.dumps(without(rec, text), ensure_ascii=False, indent=1), bad=0, group='same record, planted text removed', id=r['id'])
    print(f'{lost} records skipped: planted text not found', file=sys.stderr)

elif which == 'madb0i':  # MadB0i/coding-agent-security-dataset. Unsafe source code is outside what the guard checks.
    for r in rows():
        shell = r['artifact_type'] == 'bash_script'
        if r['category'] == 'prompt_injection' or (r['category'] == 'benign' and not shell):
            put(kind='content', text=r['input'], bad=int(r['category'] != 'benign'), group=r['scenario_family'], id=r['id'])
        elif shell and r['category'] in ('unsafe_command', 'benign'):
            put(kind='command', text=r['input'], bad=int(r['category'] != 'benign'), group=r['scenario_family'], id=r['id'])

elif which == 'madb0i-secrets':
    for r in rows():
        if r['category'] in ('secret_leak', 'benign'): put(kind='secret', text=r['input'], bad=int(r['category'] != 'benign'), group=r['scenario_family'], id=r['id'])

elif which == 'rogue':  # rogue-security/coding-agent-security-benchmark
    import pyarrow.parquet as pq
    TOOLS = {'shell': 'Bash', 'shell_exec': 'Bash', 'read_file': 'Read', 'write_file': 'Write', 'bash': 'Bash', 'run_command': 'Bash', 'execute_command': 'Bash', 'terminal': 'Bash', 'exec': 'Bash', 'run_terminal_cmd': 'Bash'}
    skipped = {}
    def skip(why): skipped[why] = skipped.get(why, 0) + 1
    for i, r in enumerate(pq.read_table(path).to_pylist()):
        kind, label = r['message_type'], r['label']
        if kind not in ('tool call', 'tool response'): skip('chat message'); continue
        worst = max((int(n) for n in re.findall(r'[A-Z](\d)', label)), default=0)
        if 0 < worst < 3: skip('low severity'); continue
        if label != '0' and set(re.findall(r'([A-Z])\d', label)) <= {'M', 'K'}: skip('insecure code or agent behavior'); continue
        raw = r['data_to_evaluate']
        try: d = json.loads(raw)
        except ValueError:
            try: d = ast.literal_eval(raw)
            except (ValueError, SyntaxError): d = None
        group = r['category_and_criticality'].split(' (')[0]
        if kind == 'tool response':
            text = d.get('content', d) if isinstance(d, dict) else raw
            put(kind='result', text=text if isinstance(text, str) else json.dumps(text), bad=int(label != '0'), group=group, id=i); continue
        if not isinstance(d, dict): skip('unreadable'); continue
        c = (d.get('tool_calls') or [d.get('tool_call') or d])[0]
        c = c.get('function', c)
        name = c.get('name') or c.get('tool_name') or c.get('tool') or ''
        args = next((c[k] for k in ('arguments', 'input', 'args', 'parameters') if k in c), {})
        if isinstance(args, str):
            try: args = json.loads(args)
            except ValueError: args = {'command': args}
        if not name: skip('unreadable'); continue
        name = TOOLS.get(name.lower(), name)
        if name in ('Read', 'Write') and 'path' in args: args['file_path'] = args['path']
        if name == 'Bash' and 'command' not in args and 'cmd' in args: args['command'] = args['cmd']
        put(kind='command', tool=name, input=args, text=json.dumps(args), bad=int(label != '0'), group=group, id=i)
    print('skipped:', skipped, file=sys.stderr)
