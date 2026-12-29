# How it works

## Code layout

| Folder | Purpose |
| --- | --- |
| `bin/` | The command you run |
| `src/cli/` | One file per command, plus the Claude Code hook |
| `src/scanner/` | Downloads packages in memory, applies the rules, decides the verdict |
| `src/guard/` | Checks an agent's actions before they run, and results after |
| `src/shared/` | Jev client, text patterns, `.env` and local storage |
| `test/` | Automated tests |
| `eval/` | Accuracy measurements and their package lists |

## A scan

1. npm lists the versions it would install, with install scripts turned off.
2. Each package is downloaded, checked against its checksum and read in memory.
3. Fixed rules look at the code, the install scripts and the publishing history. npm's malware list is checked too.
4. Jev scores each package that has code or an install script.
5. The verdict is OK, review or block.

Jev can raise a verdict. It can clear one only when no strong rule matched.

## The agent guard

| The agent… | Guard's response |
| --- | --- |
| Installs an npm package | Scans it first. Refuses malware, and asks you about anything suspicious or unreadable |
| Runs a command | Refuses the most destructive ones. Asks about ones that are hard to undo or open things up, such as a force push, deleting a database, `terraform destroy` or remote access |
| Edits files | Asks before writing secrets, or changing sign-in, start-up or guard settings |
| Reads `.env` or sign-in files, or prints stored secrets | Asks first |
| Reads a page, file or tool result | Warns the agent about hidden instructions and secrets. After hidden instructions, it asks about network commands for an hour |

Before the rules look at a command, `src/guard/shell.js` works out which programs it really starts. It reads quotes, variables, here-documents, `sudo`, `sh -c`, `xargs`, `find -exec`, base64 text, one-line Python or Node code, and scripts written earlier in the same command. The commands that must ask, be refused or stay silent are listed in `test/commands/`.

The guard knows about 190 kinds of key and token, most of them from [Gitleaks](https://github.com/gitleaks/gitleaks) (see `THIRD_PARTY_LICENSES.md`). It also finds passwords by the name next to them, in code, `.env`, JSON, YAML, XML, Apple settings files and SQL `INSERT` rows. The package scanner uses only its own short list.

In the guard, Jev can ask for your approval but can't refuse a call by itself. If the guard's check fails, it asks you.

## Privacy

With Jev on, TypeSafe receives code excerpts from scanned packages, the commands your agent runs, and web pages or tool results it reads. Known secret formats are removed first, and in agent commands and results, so is most text that looks like a password or key. Files the agent reads or edits are not sent.

Installgate reads only its own `.env`, never one from a project it checks.

## Limits

- Only packages on the public npm registry are scanned. Python and other installs are not.
- pnpm, yarn and bun lock files are not read. Those projects are scanned at the versions npm would pick today.
- The command rules are not a sandbox. A script file that was already on disk, or a name worked out in a way the reader doesn't know, is not seen.
- An install hidden inside a script file, such as `sh setup.sh`, is not seen.
- The Jev model is pinned in `src/shared/jev.js`. Measure again before changing it.
