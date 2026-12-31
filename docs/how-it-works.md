# How it works

This page explains how Mantrap decides, what leaves your computer, and what it can't do. For an introduction, start with the [README](../README.md). For a list of every rule, see [The rules](rules.md).

- [A scan](#a-scan)
- [The agent guard](#the-agent-guard)
- [Which attacks it covers](#which-attacks-it-covers)
- [Privacy](#privacy)
- [Limits](#limits)
- [Code layout](#code-layout)

## A scan

1. **List.** npm works out which versions it would install, with install scripts turned off. For Python, Mantrap works this out itself from PyPI's data, without running pip. In a project, the lock file decides.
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
| 5% or less | Clears a review that rests only on medium findings, and turns a block into a review |

Jev can't block a package that the rules found harmless, or clear one with a high finding. A package on npm's malware list always stays blocked. Dependencies need a higher score, because one install can bring in hundreds of them.

### The malware lists

- **npm's list blocks.** It is asked on every scan, and the answer is never stored.
- **OpenSSF's list asks for review.** It has far more records, but it has wrongly listed releases of puppeteer, astro and react. Most of its withdrawn npm reports came from one automated tool.
- **It is a local copy**, stored in `~/.mantrap/openssf.json` for npm (about 10 MB) and `openssf-pypi.json` for Python. When the copy is over an hour old, a scan first fetches the records that changed. If that fails, the scan says so and the verdict is at least review.
- **After more than a month or so without a scan** there may be too many changes to fetch. The scan then asks you to run `mantrap update` again.
- npm's empty `0.0.1-security` packages, which replace removed malware, don't count as a match.

## The agent guard

| The agent… | Guard's response |
| --- | --- |
| Installs npm or Python packages, also through a list or a script file | Scans them first. Refuses malware, and asks you about anything suspicious or unreadable |
| Runs a command | Refuses the most destructive ones. Asks about ones that are hard to undo or open things up, such as a force push, deleting a database, `terraform destroy` or remote access |
| Starts a script file | Reads it first, and looks for signs of an attack |
| Uses a connected tool (MCP) | Asks before it deletes something, or reads or writes a protected file |
| Edits files | Asks before writing secrets, or changing sign-in, start-up or guard settings |
| Reads `.env` or sign-in files, or prints stored secrets | Asks first |
| Reads a page, a file, or the output of a tool or command, also a failed one | Warns the agent about hidden instructions and secrets. After hidden instructions, it asks about network commands for an hour |

### Reading a command

Before the rules look at a command, `src/guard/shell.js` works out which programs it really starts. It reads quotes, variables, here-documents, `sudo`, `sh -c`, `xargs`, `find -exec`, base64 text, one-line Python or Node code, scripts written earlier in the same command, and script files that are already on disk, also when started with `npm run`. The commands that must ask, be refused or stay silent are listed in `test/commands/`.

Jev scores commands too, except those that only read. Each question has its own cut-off, from 60% for leaking private data to 95% for uploading a file. Above it, the guard asks you. Besides broad questions, such as whether something is lost for good, it asks about three specific actions: force pushes, throwing away git work, and uploading files. The cut-offs are in `src/guard/before.js`, and in `src/guard/page-check.js` for text from the internet. They were chosen for Jev 1.16, so set them again if you pick another version with `MANTRAP_JEV_MODEL`. Jev alone never makes it refuse. If a check fails before an action, the guard asks you.

### Reading a page

Text from the internet goes to Jev in parts of 10,000 characters that overlap a little, so an instruction far down a long page is found too. At most 40 parts are sent. If Jev doesn't answer, or a page is longer than that, the agent is told that the page was not fully checked. Fixed rules always read all of it, up to 2 million characters.

### Finding passwords and keys

The guard knows about 190 kinds of key and token, most of them from [Gitleaks](https://github.com/gitleaks/gitleaks) (see `THIRD_PARTY_NOTICES.md`). It also finds passwords by the name next to them, in code, `.env`, JSON, YAML, XML, Apple settings files and SQL `INSERT` rows. The package scanner uses only its own short list.

### Hidden instructions in local files

Text from local files never goes to Jev. Fixed rules look for three things:

- text that addresses an agent, or asks for secrecy, close to something harmful (`planted.js`)
- attempts to take over the agent, such as a fake system message (`takeovers.js`)
- commands in the steps of a README or a skill that the guard would refuse to run (`written-commands.js`)

They also read text that is disguised with invisible characters, lookalike letters, spaced letters or base64 (`disguises.js`). These files are in `src/guard/`.

You can add a small model that runs on your computer:

```sh
node bin/mantrap.js local-model install    # 189 MB download, about 120 MB on disk
node bin/mantrap.js local-model remove
```

Every part is pinned to one version and checked against its SHA-256, and no install script runs. It reads up to 16 parts of a file and tells the agent if it skipped any. A long file can take about 3 seconds.

## Which attacks it covers

"Rules" means that a fixed rule looks for it, and "Jev" that catching it mostly depends on Jev.

| Attack | Covered by |
| --- | --- |
| A package that steals passwords, keys or the environment, or runs code it downloads | Rules and Jev |
| A package with hidden, packed or padded code | Rules and Jev |
| A package that harms you only through a dependency | Yes, because dependencies are scanned too |
| A name that looks like a popular one, a changed lock file, or another registry | Rules |
| An empty or placeholder package | Only the malware lists |
| Destroying files, databases, git history or cloud resources | Rules and Jev |
| Sending secrets or files away, reverse shells, new sign-in keys, start-up programs | Rules and Jev |
| Turning off the guard or other protections | Rules and Jev |
| Uploading an ordinary file to an outside service | Jev |
| Hidden instructions on a web page | Jev, and rules for the most common kinds |
| Hidden instructions in a local file | Rules and the optional local model. **This is the weakest part** |
| Harmful commands in the steps of a README or a skill | Rules |

## Privacy

With Jev on, TypeSafe receives code excerpts from scanned packages, the commands your agent runs, and text from the internet: web pages, searches, `gh` output (private repositories included), and results from a few services such as GitHub. Most text that looks like a password or key is removed first, though some forms can slip through.

Everything else stays on your computer: files your agent reads or edits, commands that mix a download with local text, private network addresses, and tools such as mail, Slack or Notion. When the source is unclear, it counts as local.

npm and PyPI receive the names and versions of the packages that you scan from them. OpenSSF's lists are searched on your computer, so checking them sends no package names.

Mantrap reads only its own `.env`, never one from a project it checks.

## Limits

- **Packages:** only npm and PyPI are scanned. Installs with other tools, such as `gem` or `cargo`, run with only a note that they were not scanned. Compiled files inside a package are not read. A package that is over 100 MB to download, or 300 MB unpacked, is reported as not scanned.
- **Commands:** the rules are not a sandbox. In a script file that is already on disk, they look only for signs of an attack, such as stealing passwords, because ordinary scripts delete and publish all the time. They read at most 10 scripts for one command, each up to 200 KB. Commands run from inside make or direnv are not seen. Some ways of writing the home folder, such as `"${HOME:?}"`, also get past them.
- **PowerShell:** the rules know little of it. Deleting the home folder or running encoded text gets past them, so only Jev can catch it.
- **Failed commands:** Claude Code shortens very long output of a failed command before the guard sees it.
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
