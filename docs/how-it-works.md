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
3. Fixed rules look at the code, the install scripts and the publishing history. npm's malware list is checked too, and [OpenSSF's](https://github.com/ossf/malicious-packages) if you have downloaded it.
4. Jev scores each package that has code or an install script.
5. The verdict is OK, review or block.

Jev can raise a verdict. It can clear one only when no strong rule matched.

### The two malware lists

- **npm's list blocks.** It is asked on every scan, and the answer is never stored.
- **OpenSSF's list asks for review.** It has far more records, but it has wrongly listed releases of puppeteer, astro and react. Most of its withdrawn npm reports came from one automated tool.
- **It is a local copy**, stored in `~/.installgate/openssf.json` (about 10 MB). When the copy is over an hour old, a scan first fetches the records that changed. If that fails, the scan says so and the verdict is at least review.
- **After more than a month or so without a scan** there may be too many changes to fetch. The scan then asks you to run `installgate update` again.
- npm's empty `0.0.1-security` packages, which replace removed malware, don't count as a match.

## The agent guard

| The agent… | Guard's response |
| --- | --- |
| Installs an npm package | Scans it first. Refuses malware, and asks you about anything suspicious or unreadable |
| Runs a command | Refuses the most destructive ones. Asks about ones that are hard to undo or open things up, such as a force push, deleting a database, `terraform destroy` or remote access |
| Edits files | Asks before writing secrets, or changing sign-in, start-up or guard settings |
| Reads `.env` or sign-in files, or prints stored secrets | Asks first |
| Reads a page, file or tool result | Warns the agent about hidden instructions and secrets. After hidden instructions, it asks about network commands for an hour |

Before the rules look at a command, `src/guard/shell.js` works out which programs it really starts. It reads quotes, variables, here-documents, `sudo`, `sh -c`, `xargs`, `find -exec`, base64 text, one-line Python or Node code, and scripts written earlier in the same command. The commands that must ask, be refused or stay silent are listed in `test/commands/`.

The guard knows about 190 kinds of key and token, most of them from [Gitleaks](https://github.com/gitleaks/gitleaks) (see `THIRD_PARTY_NOTICES.md`). It also finds passwords by the name next to them, in code, `.env`, JSON, YAML, XML, Apple settings files and SQL `INSERT` rows. The package scanner uses only its own short list.

In the guard, Jev can ask for your approval but can't refuse a call by itself. If the guard's check fails, it asks you.

### Hidden instructions in local files

Text from local files never goes to Jev. Fixed rules in `src/guard/planted.js` look for text that addresses an agent, or asks for secrecy, close to something harmful.

You can add a small model that runs on your computer:

```sh
node bin/installgate.js local-model install    # 189 MB download, about 120 MB on disk
node bin/installgate.js local-model remove
```

Every part is pinned to one version and checked against its SHA-256, and no install script runs. It reads up to 16 parts of a file and tells the agent if it skipped any. A long file can take about 3 seconds.

## Privacy

With Jev on, TypeSafe receives code excerpts from scanned packages, the commands your agent runs, and text from the internet: web pages, searches, `gh` output (private repositories included), and results from a few services such as GitHub. Most text that looks like a password or key is removed first, though some forms can slip through.

Everything else stays on your computer: files your agent reads or edits, commands that mix a download with local text, private network addresses, and tools such as mail, Slack or Notion. When the source is unclear, it counts as local.

npm receives the names and versions of all scanned packages. OpenSSF's list is searched on your computer, so checking it sends no package names.

Installgate reads only its own `.env`, never one from a project it checks.

## Limits

- **Packages:** only the public npm registry is scanned. Python and other installs are not. pnpm, yarn and bun lock files are not read, so those projects are scanned at the versions npm would pick today.
- **Commands:** the rules are not a sandbox. They don't see inside a script file that was already on disk, or commands run from inside vim, make or direnv. Shell arrays, some ways of writing the home folder, and `cp .env x; cat x` also get past them. PowerShell rules are thin.
- **Installs:** one hidden inside a script file, such as `sh setup.sh`, is not seen.
- **Package rules:** several read only files under 20,000 characters, so padding hides code from them. Jev still reads excerpts.
- **Secrets:** `.pgpass` lines and passwords that start with `/` are not removed.
- The Jev model is pinned in `src/shared/jev.js`. Measure again before changing it.
