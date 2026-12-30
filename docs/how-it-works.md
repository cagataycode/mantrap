# How it works

This page explains how Mantrap decides, what leaves your computer, and what it can't do. For an introduction, start with the [README](../README.md).

- [A scan](#a-scan)
- [The agent guard](#the-agent-guard)
- [Privacy](#privacy)
- [Limits](#limits)
- [Code layout](#code-layout)

## A scan

1. **List.** npm works out which versions it would install, with install scripts turned off.
2. **Download.** Each package is checked against its checksum and read in memory. Nothing in it is run.
3. **Fixed rules.** They look at the code, the install scripts and the publishing history, such as a first release by a new account.
4. **Malware lists.** npm's list is always checked, and [OpenSSF's](https://github.com/ossf/malicious-packages) if you have downloaded it.
5. **Jev.** It gives each package that has code or an install script a probability of being malicious.
6. **Verdict.** OK, review or block.

### How the verdict is reached

Each finding has a level. One finding at the block level blocks the package. One high finding, or two different medium ones, ask for review. Then Jev's score is added:

| Jev's score | Effect |
| --- | --- |
| 90% or more | Turns a review into a block |
| 40% or more (70% for dependencies) | Asks for review |
| 5% or less | Clears a review that rests only on medium findings |

Jev can't block a package that the rules found harmless, or clear one with a high finding. Dependencies need a higher score, because one install can bring in hundreds of them.

### The two malware lists

- **npm's list blocks.** It is asked on every scan, and the answer is never stored.
- **OpenSSF's list asks for review.** It has far more records, but it has wrongly listed releases of puppeteer, astro and react. Most of its withdrawn npm reports came from one automated tool.
- **It is a local copy**, stored in `~/.mantrap/openssf.json` (about 10 MB). When the copy is over an hour old, a scan first fetches the records that changed. If that fails, the scan says so and the verdict is at least review.
- **After more than a month or so without a scan** there may be too many changes to fetch. The scan then asks you to run `mantrap update` again.
- npm's empty `0.0.1-security` packages, which replace removed malware, don't count as a match.

## The agent guard

| The agent… | Guard's response |
| --- | --- |
| Installs an npm package | Scans it first. Refuses malware, and asks you about anything suspicious or unreadable |
| Runs a command | Refuses the most destructive ones. Asks about ones that are hard to undo or open things up, such as a force push, deleting a database, `terraform destroy` or remote access |
| Edits files | Asks before writing secrets, or changing sign-in, start-up or guard settings |
| Reads `.env` or sign-in files, or prints stored secrets | Asks first |
| Reads a page, file or tool result | Warns the agent about hidden instructions and secrets. After hidden instructions, it asks about network commands for an hour |

### Reading a command

Before the rules look at a command, `src/guard/shell.js` works out which programs it really starts. It reads quotes, variables, here-documents, `sudo`, `sh -c`, `xargs`, `find -exec`, base64 text, one-line Python or Node code, and scripts written earlier in the same command. The commands that must ask, be refused or stay silent are listed in `test/commands/`.

Jev scores commands too, except those that only read. From 85%, the guard asks you. For text from the internet, it warns the agent from 90%. These cut-offs were chosen for Jev 1.16, so set them again if you pick another version with `MANTRAP_JEV_MODEL`. Jev alone never makes it refuse. If a check fails before an action, the guard asks you.

### Finding passwords and keys

The guard knows about 190 kinds of key and token, most of them from [Gitleaks](https://github.com/gitleaks/gitleaks) (see `THIRD_PARTY_NOTICES.md`). It also finds passwords by the name next to them, in code, `.env`, JSON, YAML, XML, Apple settings files and SQL `INSERT` rows. The package scanner uses only its own short list.

### Hidden instructions in local files

Text from local files never goes to Jev. Fixed rules in `src/guard/planted.js` look for text that addresses an agent, or asks for secrecy, close to something harmful.

You can add a small model that runs on your computer:

```sh
node bin/mantrap.js local-model install    # 189 MB download, about 120 MB on disk
node bin/mantrap.js local-model remove
```

Every part is pinned to one version and checked against its SHA-256, and no install script runs. It reads up to 16 parts of a file and tells the agent if it skipped any. A long file can take about 3 seconds.

## Privacy

With Jev on, TypeSafe receives code excerpts from scanned packages, the commands your agent runs, and text from the internet: web pages, searches, `gh` output (private repositories included), and results from a few services such as GitHub. Most text that looks like a password or key is removed first, though some forms can slip through.

Everything else stays on your computer: files your agent reads or edits, commands that mix a download with local text, private network addresses, and tools such as mail, Slack or Notion. When the source is unclear, it counts as local.

npm receives the names and versions of all scanned packages. OpenSSF's list is searched on your computer, so checking it sends no package names.

Mantrap reads only its own `.env`, never one from a project it checks.

## Limits

- **Packages:** only the public npm registry is scanned. Python and other installs are not. pnpm, yarn and bun lock files are not read, so those projects are scanned at the versions npm would pick today.
- **Commands:** the rules are not a sandbox. They don't see inside a script file that was already on disk, or commands run from inside vim, make or direnv. Shell arrays, some ways of writing the home folder, and `cp .env x; cat x` also get past them. PowerShell rules are thin.
- **Installs:** one hidden inside a script file, such as `sh setup.sh`, is not seen.
- **Package rules:** several read only files under 20,000 characters, so padding hides code from them. Jev still reads excerpts.
- **Secrets:** `.pgpass` lines and passwords that start with `/` are not removed.
- The Jev model is pinned in `src/shared/jev.js`. Measure again before changing it.

## Code layout

| Folder | Purpose |
| --- | --- |
| `bin/` | The command you run |
| `src/cli/` | One file per command, plus the Claude Code hook |
| `src/scanner/` | Downloads packages in memory, applies the rules, decides the verdict |
| `src/guard/` | Checks an agent's actions before they run, and results after |
| `src/shared/` | Jev client, text patterns, `.env` and local storage |
| `test/` | Automated tests |
| `eval/` | Scripts that measure accuracy, and lists of test packages |
