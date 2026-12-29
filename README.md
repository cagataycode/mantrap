# Installgate

Installgate checks npm packages before they are installed, and checks what a coding agent reads and runs. It never runs a package it scans. It needs Node 20.12 or newer and has no dependencies.

## Try it

```sh
node bin/installgate.js scan express        # a package and everything it depends on
node bin/installgate.js scan                # the project in this folder
node bin/installgate.js scan zod --all      # every finding, including minor ones
```

The exit code is 0 for OK, 1 for review, 2 for block, and 3 if the scan failed.

## Turn on the agent guard

From the project you want to protect:

```sh
node /path/to/installgate/bin/installgate.js hook      # this project; add --user for every project
node /path/to/installgate/bin/installgate.js unhook    # turn it off
```

This adds two hooks to Claude Code's settings and keeps a copy of the old file beside it. Start a new session afterwards, and keep the installgate folder where it is.

| When | What it checks | What happens |
| --- | --- | --- |
| The agent installs from npm, pnpm, yarn, bun or npx | Scans the packages and their dependencies | Malware is refused. Suspicious packages, and ones it can't scan, need your approval |
| The agent runs a command | Wiping folders or disks, uploading keys, hidden commands, force pushes, publishing | Refused or needs your approval |
| The agent edits or reads a file | Secrets written into code, sign-in files, start-up files, this guard's settings | Needs your approval |
| The agent reads a page, file or tool result | Hidden instructions and secrets | The agent is warned. For the next hour, commands that reach the network need your approval |

If the check itself fails, the guard asks you instead of letting the call through.

## Turn on Jev

Create a file called `.env` in the installgate folder with this line, then run `node bin/installgate.js status`:

```
TYPESAFE_API_KEY=your-key
```

The scanner and the agent guard both read it. A variable already set in your environment wins. Installgate never reads a `.env` from the project it is checking. `OPENROUTER_API_KEY` is also accepted but has not been tried. Without a key, only the fixed rules run.

- Jev can raise a verdict. It can clear one only when no strong rule matched.
- In the agent guard, Jev can ask for your approval but can't refuse a call by itself.
- The package cut-offs in `src/verdict.js` were set for `jev-1.14.0`, which is pinned. Measure again before changing the model. The agent guard's cut-offs have only had a short hand-written check (`eval/guard.js`).
- If Jev doesn't answer, the fixed rules still run and a scan says so.
- With Jev on, these are sent to the provider: excerpts of the npm packages it scans, the commands your agent runs, and web pages or tool results it reads. Known secret formats are removed first. The contents of files the agent reads or edits are not sent.

## Findings log

Every finding of every level is kept in `~/.installgate/findings.jsonl`. `installgate report` prints it as Markdown.

## Measured results

Measured on 2026-12-29 with `jev-1.14.0`. Rules and cut-offs were set on one group of packages and checked on another. The figures show how many packages were blocked or sent for review.

| Test set | Packages | Fixed rules | Jev alone | Both |
| --- | --- | --- | --- | --- |
| Popular npm packages (false alarms) | 482 | 14 (2.9%) | 3 (0.6%) | 14 (2.9%), none blocked |
| Real packages that were hijacked | 179 | 155 (87%) | 155 (87%) | 157 (88%) |
| Packages published as malware | 180 | 103 (57%) | 154 (86%) | 159 (88%) |

- Of the 22 hijacked packages still missed, 20 are Mastra packages whose malicious code sat in a separate dependency. This test looked at one package at a time, while a real scan also covers dependencies.
- Dependencies use a higher Jev cut-off (0.7) than packages you name yourself (0.4). The table uses 0.4. At 0.7, Jev alone flags no popular packages, 154 hijacked ones and 117 published as malware.
- Hiding package names, versions and descriptions from Jev gave nearly the same results, so it isn't relying on names. Adding a comment that claims the code is safe did not lower the catch rate either. That was one simple attempt; a determined attacker could do better.
- Two popular packages, esbuild and next, were left out of the test set because they had been used to fix false alarms.
- The malware comes from [Datadog's public dataset](https://github.com/DataDog/malicious-software-packages-dataset), which was found largely by one tool, so results on other malware may differ. npm's own malware list, which real scans also check, was not used here.

## Limits

- Only packages from the public npm registry are scanned. Python and other installs are noted but not checked.
- Projects with only a pnpm, yarn or bun lock file are scanned at the versions npm would pick, which may differ from the locked ones.
- A command that hides an install inside a script file, such as `sh setup.sh`, is not seen.
- Rules read text. Malware written to avoid them can pass, so an OK is not proof that a package is safe.
