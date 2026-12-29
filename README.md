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

Set `TYPESAFE_API_KEY` or `OPENROUTER_API_KEY` in the environment Claude Code runs in, then run `installgate status`. Without a key, only the fixed rules run.

- Jev can raise a verdict. It can clear one only when no strong rule matched.
- In the agent guard, Jev can ask for your approval but can't refuse a call by itself.
- The cut-offs in `src/verdict.js` and `src/guard.js` are starting guesses. They have not been measured.
- With Jev on, these are sent to the provider: excerpts of public packages, the commands your agent runs, and web pages or tool results it reads. Known secret formats are removed first. The contents of files the agent reads or edits are not sent.

## Findings log

Every finding of every level is kept in `~/.installgate/findings.jsonl`. `installgate report` prints it as Markdown.

## Measured results

Fixed rules only, on 2026-12-29. Rules were tuned on one set of packages and measured once on another. The set-up is in `eval/`.

| Test set | Packages | Block | Review | Missed or passed |
| --- | --- | --- | --- | --- |
| Popular npm packages | 482 | 0 | 14 (2.9%) | 468 passed |
| Real packages that were hijacked | 179 | 94 | 61 | 24 missed (13%) |
| Packages published as malware | 180 | 51 | 52 | 77 missed (43%) |

An automatic grouping of the misses:

- **Hijacked, 24 missed:** in 20, the malicious code sat in a separate dependency. This test looked at one package at a time, while a real scan also covers dependencies. The other 4 are true misses.
- **Published as malware, 77 missed:** 37 look like mass-published spam and 8 contain no code. The other 32 are true misses.

Two popular packages, esbuild and next, were left out of the test set because they had been used to fix false alarms. The malware comes from [Datadog's public dataset](https://github.com/DataDog/malicious-software-packages-dataset), which was itself found largely by one tool, so results on other malware may differ. npm's own malware list, which real scans also check, was not used in this test.

## Limits

- Only packages from the public npm registry are scanned. Python and other installs are noted but not checked.
- Projects with only a pnpm, yarn or bun lock file are scanned at the versions npm would pick, which may differ from the locked ones.
- A command that hides an install inside a script file, such as `sh setup.sh`, is not seen.
- Rules read text. Malware written to avoid them can pass, so an OK is not proof that a package is safe.
