# Installgate

Checks npm packages before they are installed, and checks what a coding agent reads and runs. Fixed rules look for known tricks, and [Jev](https://typesafe.ai) scores how likely each package is to be malicious. Scanned packages are never run.

**Findings:** with both, it caught 88% to 97% of real malware packages in our tests and wrongly flagged 1% to 3% of others. The agent guard caught nearly all hidden instructions in web and tool results, and 71% of a mixed set of risky actions. See [the results](docs/results.md), including what it missed.

## Set up

You need Node 20.12 or newer. There is nothing to install. To use Jev, put your key in a `.env` file in this folder:

```
TYPESAFE_API_KEY=your-key
```

To check OpenSSF's malware list as well as npm's, download it once (about 50 MB). Scans then keep it up to date:

```sh
node bin/installgate.js update
```

## Scan

```sh
node bin/installgate.js scan express    # a package and its dependencies
node bin/installgate.js scan            # the project in the current folder
```

Add `--all` for minor findings or `--json` for full output. The exit code is 0 for OK, 1 for review, 2 for block and 3 if the scan failed.

## Guard Claude Code

Run this from the project you want to protect, then start a new Claude Code session:

```sh
node ~/projects/installgate/bin/installgate.js hook      # turn on
node ~/projects/installgate/bin/installgate.js unhook    # turn off
```

## Other commands

- `status` shows whether Jev is on, and when OpenSSF's list was last checked.
- `report` prints every finding so far. They are stored in `~/.installgate/findings.jsonl`.

## Read more

- [Results](docs/results.md): what it caught, missed and wrongly flagged
- [How it works](docs/how-it-works.md): code layout, decisions, privacy and limits
- [Measuring](eval/README.md): how to repeat the tests
