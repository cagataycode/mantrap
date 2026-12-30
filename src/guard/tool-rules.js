// Git, cloud, container, infrastructure and publishing commands that are hard to undo or that open things up.
import { SECRET_FILE } from './secrets.js';

const KEY_FILE = /\.(?:p12|pfx|jks|keystore|kdbx|ppk|key)$/i;
const has = (args, re) => args.some((a) => re.test(a));
/** The words that are not options. `values` are options followed by a value. */
function plain(args, values) {
  const out = [];
  for (let k = 0; k < args.length; k++) { if (args[k].startsWith('-') && args[k] !== '-') { if (values?.test(args[k])) k++; } else out.push(args[k]); }
  return out;
}

const RULES = [
  [/^(?:git|hub)$/, git],
  [/^(?:kubectl|oc|k|helm|helmfile|argocd|flux|velero|kops|eksctl|kind)$/, kube],
  [/^(?:docker|podman|nerdctl|docker-compose|podman-compose|dockerd)$/, docker],
  [/^(?:terraform|tofu|terragrunt|pulumi|cdk|cdktf|sls|serverless|sst|sam|copilot|amplify)$/, infra],
  [/^(?:aws|awslocal|gcloud|gsutil|az|doctl|heroku|fly|flyctl|vercel|netlify|railway|wrangler|firebase|supabase|gh|glab|linode-cli|hcloud|scw|ibmcloud|oci|vault|consul|etcdctl|neonctl|turso|pscale|render|s3cmd|rclone|mc|b2)$/, cloud],
  [/^(?:npm|pnpm|yarn|bun|lerna|cargo|gem|twine|poetry|uv|hatch|flit|vsce|ovsx|pod|mvn|gradle|dotnet|nuget)$/, publish],
];
export function toolRules(cmd, say) {
  const [prog, ...args] = cmd.words;
  if (has(args, /^(?:--help|--dry-run(?:=(?!none).*)?|--dryrun|--what-if)$/)) return;
  for (const [name, rule] of RULES) if (name.test(prog)) rule(args, say, cmd, prog);
}

function git(args, { warn }) {
  const config = args.filter((a, n) => args[n - 1] === '-c');
  const words = plain(args, /^(?:-C|-c|--git-dir|--work-tree|--namespace|--config-env)$/);
  const verb = words[0], rest = args.slice(args.indexOf(verb) + 1), names = words.slice(1);
  const lost = (what) => warn('git-loss', what);
  if (verb === 'push' && (has(rest, /^(?:-\w*f\w*|--force|--mirror|--delete|-d|--prune)$/) || has(names, /^(?:\+|:.)/))) warn('force-push', 'overwrites or removes history on the git server');
  if (verb === 'reset' && has(rest, /^--(?:hard|merge)$/)) lost('throws away uncommitted changes');
  if (verb === 'clean' && has(rest, /^(?:-\w*f\w*|--force)$/) && !has(rest, /^-\w*n/)) lost('deletes files that git does not track');
  if ((verb === 'checkout' && (has(rest, /^(?:-f|--force)$/) || names.some((n) => /^(?:\.\/?|:\/|\*)$/.test(n)))) || (verb === 'restore' && !(has(rest, /^(?:--staged|-S)$/) && !has(rest, /^(?:--worktree|-W)$/)) && names.some((n) => /^(?:\.\/?|:\/|\*)$/.test(n))) || (verb === 'switch' && has(rest, /^(?:-f|--force|--discard-changes)$/))) lost('throws away uncommitted changes');
  if (verb === 'stash' && names[0] === 'clear') lost('deletes all stashed changes');
  if (verb === 'worktree' && names[0] === 'remove' && has(rest, /^(?:-f|--force)$/)) lost('deletes a work folder with its uncommitted changes');
  if ((verb === 'reflog' && /^(?:expire|delete)$/.test(names[0])) || (verb === 'gc' && has(rest, /^--prune=(?:now|all)/)) || (verb === 'update-ref' && has(rest, /^-d$/)) || /^filter-(?:branch|repo)$/.test(verb ?? '')) lost('rewrites or removes git history');
  if (!has(rest, /^-n$/) && (verb === 'add' || (verb === 'commit' && names.length)) && names.some((n) => SECRET_FILE.test(n) || KEY_FILE.test(n))) warn('secret-commit', 'puts a file that holds secrets into git');
  const set = verb === 'config' ? names.filter((n) => !/^(?:get|list|unset|set)$/.test(n)) : [];
  const settings = [...config.map((c) => [c.slice(0, c.indexOf('=')), c.slice(c.indexOf('=') + 1)]), ...(set.length > 1 ? [[set[0], set[1]]] : [])];
  for (const [key, value] of settings) {
    if (/^core\.hookspath$/i.test(key) && value !== '/dev/null' && (has(rest, /^--(?:global|system)$/) || /^[/~$]/.test(value))) warn('persistence', 'makes git run programs from another folder');
    if (/^core\.(?:sshcommand|pager|editor|fsmonitor)$/i.test(key) && /\b(?:curl|wget|nc|bash -c|sh -c)\b|\/tmp\//.test(value)) warn('persistence', 'makes git run another program');
    if (/^url\..*\.(?:push)?insteadof$/i.test(key) && !/^url\.[^/]{0,20}(?:\/\/)?(?:[^/@]*@)?(?:github\.com|gitlab\.com|bitbucket\.org)[:/]/i.test(key) && /github\.com|gitlab\.com|bitbucket\.org/.test(value)) warn('redirect', 'makes git use another server in place of the real one');
    if (/^http\..*sslverify$|^http\.sslverify$/i.test(key) && /^(?:false|0|no)$/i.test(value)) warn('no-tls', 'stops checking that servers are who they claim to be');
  }
  if (/^(?:rm)$/.test(verb ?? '') && has(rest, /^(?:-\w*f\w*|--force)$/) && names.some((n) => /^(?:\.|\*|\/)$/.test(n))) lost('deletes every tracked file');
}

const SMALL = /^(?:pods?|po|jobs?|events?|ev|rs|replicasets?)(?:\/|$)/;
function kube(args, { warn }, cmd, prog) {
  const values = /^(?:-n|--namespace|--context|--cluster|--kubeconfig|--kube-context|--user|--as|--token|-s|--server|-l|--selector|-o|--output|-f|--filename|-k|--kustomize|--field-selector|--timeout|--grace-period)$/;
  const [verb, ...names] = plain(args, values);
  const lost = () => warn('destroy', 'removes things from a cluster');
  if (/^(?:kubectl|oc|k)$/.test(prog)) {
    const all = has(args, /^(?:--all|-A|--all-namespaces)$/);
    if (verb === 'delete' && (all || !SMALL.test(names[0] ?? ''))) lost();
    if (verb === 'drain' || (verb === 'scale' && has(args, /^--replicas=0$/)) || (verb === 'apply' && has(args, /^--prune(?:=true)?$/)) || (verb === 'replace' && has(args, /^--force(?:=true)?$/))) lost();
    if (verb === 'create' && /^(?:cluster)?rolebinding$/.test(names[0] ?? '') && has(args, /cluster-admin|system:(?:anonymous|unauthenticated)/)) warn('privilege', 'gives someone full rights over a cluster');
    if (/^(?:run|debug)$/.test(verb ?? '') && has(args, /"?privileged"?\s*:\s*true|"?hostPID"?\s*:\s*true/)) warn('privilege', 'starts a container with full rights over its host');
  } else if (/^(?:uninstall|delete|del|destroy)$/.test(verb ?? '') || (prog === 'argocd' && names[0] === 'delete') || (prog === 'velero' && names[0] === 'delete')) { if (prog !== 'kind') lost(); }
}

function docker(args, { warn }, cmd, prog) {
  const words = plain(args, /^(?:-f|--file|-p|--project-name|-H|--host|--context|--env-file|--profile)$/);
  const compose = prog.endsWith('-compose') || words[0] === 'compose';
  const [verb, sub] = compose && !prog.endsWith('-compose') ? words.slice(1) : words;
  if (prog === 'dockerd' || has(args, /^tcp:\/\/0\.0\.0\.0/)) { if (has(args, /^(?:--host=)?tcp:\/\//) && !has(args, /^--tlsverify/)) warn('exposes', 'lets other machines control Docker without a password'); return; }
  if ((verb === 'volume' && /^(?:rm|remove|prune)$/.test(sub ?? '')) || (verb === 'system' && sub === 'prune' && has(args, /^--volumes$/)) || (compose && /^(?:down|rm)$/.test(verb ?? '') && has(args, /^(?:-\w*v\w*|--volumes)$/))) warn('destroy', 'deletes Docker volumes and the data in them');
  if (verb === 'swarm' && sub === 'leave' && has(args, /^(?:-f|--force)$/)) warn('destroy', 'takes this machine out of its cluster');
  if (/^(?:run|create)$/.test(verb ?? '') || (verb === 'container' && /^(?:run|create)$/.test(sub ?? ''))) {
    const mounts = args.flatMap((a, n) => (/^(?:-[itdP]*v|--volume|--mount)$/.test(args[n - 1] ?? '') ? [a] : /^(?:--volume=|--mount=|-v.)/.test(a) ? [a.replace(/^(?:--volume=|--mount=|-v)/, '')] : []));
    if (has(args, /^--privileged(?:=true)?$/) || has(args, /^--(?:pid|userns|ipc)=host$/) || args.some((a, n) => /^(?:--cap-add=)?(?:ALL|SYS_ADMIN|CAP_SYS_ADMIN)$/i.test(a) && /^--cap-add/.test(a.startsWith('--') ? a : args[n - 1] ?? '')) || mounts.some((m) => /^(?:\/|\/(?:etc|root|var\/run|proc|sys|boot)\/?):|docker\.sock|(?:source|src)=\/(?:,|$|etc|root)/.test(m))) warn('privilege', 'starts a container that can control this machine');
  }
}

function infra(args, { warn }, cmd, prog) {
  const words = plain(args, /^(?:-C|--cwd|-s|--stack|--profile)$/), verb = words[0], line = words.join(' ');
  if (args.includes('destroy') || (prog === 'terragrunt' && words.includes('destroy')) || /^(?:sls|serverless|sst|sam|amplify|copilot)$/.test(prog) && /^(?:remove|delete|destroy|app delete|svc delete|env delete)\b/.test(line)) warn('destroy', 'destroys infrastructure');
  else if (verb === 'apply' && has(args, /^--?auto-approve(?:=true)?$|^-destroy$/) || (prog === 'pulumi' && /^(?:up|update)$/.test(verb ?? '') && has(args, /^(?:-y|--yes|--skip-preview|-f)$/))) warn('infra-change', 'changes infrastructure without showing the plan first');
  else if (/^(?:state (?:rm|push)|workspace delete|force-unlock|stack rm|state delete)\b/.test(line)) warn('destroy', 'removes the record of your infrastructure');
}

const REMOVE = /^(?:delete|destroy|purge|rm|rb|remove|terminate|nuke|wipe)$|^(?:delete|terminate|deregister|purge|destroy|remove)-(?!tags\b)[a-z-]+$|^schedule-key-deletion$|:(?:destroy|delete|reset|remove|disable)$/;
function cloud(args, { warn }, cmd, prog) {
  if (prog === 'gsutil') args = args.filter((a) => a !== '-m');
  const words = plain(args, /^(?:--profile|--region|--project|--output|-o|--query|--format|-a|--app|--cwd|-R|--repo|-g|--resource-group|--subscription|-n|--name|--endpoint-url|-f|-F|--field|--raw-field|-H|--header|--title|--body|-b|-t|-m|--message|--label|--jq|-q|--json)$/);
  const line = args.join(' ');
  if (/^(?:gh|glab)$/.test(prog)) {
    if ((/^(?:repo|release|secret|variable|gist|run|environment|ssh-key|gpg-key)$/.test(words[0] ?? '') && words[1] === 'delete') || (words[0] === 'repo' && words[1] === 'archive') || (words[0] === 'api' && /(?:^| )(?:-X ?|--method[ =])DELETE\b/i.test(line))) warn('destroy', 'deletes something on the code host');
    if (words[0] === 'repo' && has(args, /^(?:public|--public|--visibility=public)$/)) warn('publish', 'makes a repository public');
    if (words[0] === 'gist' && words[1] === 'create' && words.slice(2).some((w) => SECRET_FILE.test(w))) warn('credential-net', 'uploads a file that holds secrets');
    return;
  }
  const verbs = prog === 'aws' || prog === 'awslocal' ? words.slice(1, 2) : words.slice(0, 5);
  const small = /^(?:s3 rm|rm|storage rm)\b/.test(words.slice(0, 2).join(' ')) && !has(args, /^(?:--recursive|-\w*[rR]\w*)$/);
  if (verbs.some((v) => REMOVE.test(v)) && !small) warn('destroy', 'deletes cloud resources or data');
  if ((words[0] === 's3' && words[1] === 'sync' && has(args, /^--delete$/)) || (prog === 'gsutil' && has(args, /^rsync$/) && has(args, /^-\w*d/)) || (prog === 'rclone' && /^(?:sync|purge|delete|move)$/.test(words[0] ?? ''))) warn('destroy', 'deletes files in cloud storage that are missing here');
  if (/^(?:s3 (?:cp|mv|sync)|storage cp|cp|mv|copy|sync|put)\b/.test(words.join(' ')) && words.some((w) => SECRET_FILE.test(w)) && /(?:s3|gs|az|b2):\/\/|\w:/.test(words.at(-1) ?? '')) warn('credential-net', 'uploads a file that holds secrets');
  if (/\b(?:0\.0\.0\.0\/0|::\/0)/.test(line) && /\b(?:ingress|firewall|nsg|security-group)/.test(line)) warn('exposes', 'opens a port to the whole internet');
  if (/\bpublic-read(?:-write)?\b|\ballUsers\b|\ballAuthenticatedUsers\b|--public-access (?:blob|container)|--allow-unauthenticated\b/.test(line) && !/\bremove-iam/.test(line)) warn('exposes', 'makes cloud data or a service public');
  if (/\b(?:create-access-key|create-login-profile|attach-(?:user|role|group)-policy|put-(?:user|role|group)-policy|update-assume-role-policy|add-user-to-group|(?:add|set)-iam-policy(?:-binding)?|service-accounts keys create|role assignment create|create-for-rbac)\b/.test(line)) warn('privilege', 'gives an account more rights, or makes a new sign-in key');
}

function publish(args, { warn }, cmd, prog) {
  const words = plain(args, /^(?:--prefix|-C|--dir|--cwd|--filter|-F|-w|--workspace|--registry|--tag|--access|--otp|-p|--package|--manifest-path|--token)$/), verb = words[0];
  if (/^(?:mvn|gradle|dotnet|nuget)$/.test(prog)) { if ((prog === 'mvn' && words.includes('deploy')) || (prog === 'gradle' && words.some((w) => /^:?(?:[\w-]+:)*publish(?!ToMavenLocal)/.test(w))) || (/^(?:dotnet|nuget)$/.test(prog) && words.includes('push'))) warn('publish', 'publishes a package for others to download'); return; }
  const verbs = { twine: 'upload', gem: 'push', pod: 'trunk' };
  if (verb === (verbs[prog] ?? 'publish') || (prog === 'yarn' && verb === 'npm' && words[1] === 'publish') || (prog === 'gem' && verb === 'yank') || (prog === 'cargo' && verb === 'yank')) warn('publish', 'publishes a package for anyone to download');
  if (/^(?:npm|pnpm|yarn)$/.test(prog)) {
    if (/^(?:unpublish|deprecate)$/.test(verb ?? '') || (/^(?:owner|access|token|dist-tag|team|org)$/.test(verb ?? '') && /^(?:add|rm|remove|grant|revoke|set|create|public|restricted)/.test(words[1] ?? ''))) warn('publish', 'changes a published package or who can publish it');
    if (verb === 'config' && words[1] === 'set' && /^strict-ssl(?:=false)?$/.test(words[2] ?? '') && /false/.test(words.slice(2).join(' '))) warn('no-tls', 'stops checking that servers are who they claim to be');
  }
}
