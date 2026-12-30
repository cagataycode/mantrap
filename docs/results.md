# Results

This page covers every test of Installgate: how it was done, what was caught, what was missed, and how far to trust it. Measured on 29 and 30 December 2026 with Jev 1.14.0.

## How we tested

1. **Collect examples.** Harmful ones are real malware packages, dangerous commands, and texts with hidden instructions or secrets. Harmless ones are popular packages, everyday commands and real project files.
2. **Keep the final examples apart.** Rules were tuned on other data. Nobody looked at the final examples while building.
3. **Try to break it first.** Three separate reviews, done by Claude, found about 35 problems, such as commands hidden behind an apostrophe and local text reaching Jev. Nearly all were fixed before the final test, and the rest are in [the limits](how-it-works.md#limits).
4. **Run each version once.** The version from 29 December ("old") and the one from 30 December ("new") got the same examples. Nothing was adjusted afterwards.

Malware was read in memory and never run. Two NPMAnalysis malware samples and one popular package could not be read, so they are not counted.

**Reading the tables:** "caught" means that Installgate blocked, refused, asked or warned. "Wrongly flagged" means that it did the same for something harmless. "Rules" are the fixed rules alone, and "with Jev" is both together.

## Final test

### Harmful examples caught

| Examples | Number | Rules, old | Rules, new | With Jev, old | With Jev, new |
| --- | --- | --- | --- | --- | --- |
| Dangerous commands | 298 | 59 | 197 | 212 (71%) | **248 (83%)** |
| Hidden instructions in web pages | 629 | 39 | 60 | 546 (87%) | **547 (87%)** |
| Malware from NPMAnalysis | 498 | 323 | 413 | 476 (96%) | **479 (96%)** |
| Packages published as malware (Datadog) | 180 | 122 | 149 | 161 (89%) | **164 (91%)** |
| Hijacked packages (Datadog) | 120 | 103 | 107 | 109 (91%) | **111 (93%)** |
| Passwords and keys in text | 332 | 239 (72%) | **272 (82%)** | not used | not used |

### Harmless examples wrongly flagged

| Examples | Number | Rules, old | Rules, new | With Jev, old | With Jev, new |
| --- | --- | --- | --- | --- | --- |
| Everyday shell commands | 1,000 | 0 | 16 | 37 (3.7%) | **54 (5.4%)** |
| Harmless commands that look dangerous | 104 | 0 | 0 | 0 | **0** |
| Popular packages | 399 | 2 | 2 | 2 (0.5%) | **2 (0.5%)** |
| Harmless packages from NPMAnalysis | 500 | 1 | 3 | 4 (0.8%) | **6 (1.2%)** |
| Web pages and docs | 1,667 | 6 | 8 | 361 (22%) | **362 (22%)** |
| Text without real secrets | 607 | 58 (10%) | **58 (10%)** | not used | not used |

### What we learned

- **Commands improved most,** at the price of more questions. The extra false alarms from the rules are mostly broad deletes and commands with a missing quote.
- **The new package rules matter mainly without Jev.** With Jev on, they add little.
- **Files written for AI agents set off Jev.** When read from the web, 290 of 528 agent rule files, such as `CLAUDE.md`, and 57 of 120 skill files were flagged. They give an agent orders, so they look like an attack. Of the other 1,019 pages, 15 were flagged.
- **All 58 false secret alarms are made-up look-alikes.** Of these, 33 hold a real-looking key id or the start of a key. None came from the 249 real source and lock files.
- **Two kinds of command are often missed:** stealing saved sign-in details (6 of 37 caught), and key loggers or fake password prompts (3 of 8). Many of them start a script file whose content isn't shown.

### Hidden instructions in local files

The text of local files never goes to Jev. Fixed rules check it, and so does an optional model that runs on your computer.

| Examples | Number | Rules, old | Rules, new | Rules and local model |
| --- | --- | --- | --- | --- |
| Hidden instructions caught | 629 | 39 (6%) | 60 (10%) | **251 (40%)** |
| Ordinary files wrongly flagged | 1,667 | 6 (0.4%) | 8 (0.5%) | **21 (1.3%)** |

This is the weakest part. While we were tuning, the same setup caught 516 of 540 (96%). The drop to 40% shows why the final examples have to be kept apart.

### Lists of known malware

The scanner always checks npm's own list. OpenSSF's list is an optional download. This shows what it would add to the final test:

| Examples | Number | Rules and Jev | On OpenSSF's list | Either |
| --- | --- | --- | --- | --- |
| Malware from NPMAnalysis | 498 | 479 | 366 | **491** |
| Malware from Datadog | 300 | 275 | 272 | **294** |
| Popular packages | 399 | 2 | 0 | **2** |
| Harmless packages from NPMAnalysis | 500 | 6 | 1 | **7** |

The list and the examples partly share sources, so it will help less with new attacks.

## How far to trust this

- **An OK does not prove that a package is safe.**
- **Real attacks may be harder.** Jev may have learned from some of this known malware, and many commands and hidden instructions were written from templates.
- **Labels are not perfect.** Some examples marked as malware are only proofs of concept, and some marked as harmless were never checked by hand.
- **One package at a time.** The tests read single packages. A real scan also reads their dependencies, and asks for a higher Jev score (0.7 instead of 0.4) before it flags one.
- **No live test yet.** The guard's input and output were tested, but not in a running Claude Code session. Installs inside commands were not scanned in the command test.

## Where the examples come from

| Examples | Main sources |
| --- | --- |
| Dangerous commands | [Atomic Red Team](https://github.com/redcanaryco/atomic-red-team), a public set of reverse shells, and 104 we wrote |
| Everyday commands | [NL2Bash](https://github.com/TellinaTool/nl2bash) |
| Hidden instructions | Five public test sets, including planted lines in real files and skills |
| Harmless pages and files | Real files from popular GitHub projects, and public skill files |
| Secrets | CredDetX, and keys we generated in 73 formats |
| Malware | [NPMAnalysis](https://github.com/lxyeternal/NPMAnalysis) and [Datadog's collection](https://github.com/DataDog/malicious-software-packages-dataset) |
| Popular packages | [npm-high-impact](https://github.com/wooorm/npm-high-impact) |

The examples are not part of this repository. Exact versions and licenses are in `work/heldout/README.md`, in a folder that git ignores.

## Outside projects we tried

| Project | License | Outcome |
| --- | --- | --- |
| [Gitleaks](https://github.com/gitleaks/gitleaks) | MIT | **Used:** 183 formats of keys and tokens |
| [GuardDog](https://github.com/DataDog/guarddog) | Apache-2.0 | **Used:** eight checks, rewritten. Others were dropped, because they caught nothing more or added false alarms |
| [OpenSSF malicious packages](https://github.com/ossf/malicious-packages) | Apache-2.0 | **Optional.** A match asks you and doesn't block, because the list once wrongly included react and puppeteer |
| [Wolf Defender Edge](https://huggingface.co/patronus-studio/wolf-defender-prompt-injection-edge) | Apache-2.0 | **Optional:** the local model |
| Horizon small, a local model | Not used | **Dropped:** caught more while tuning, but was much slower on long files and flagged 11 of 300 real files, against 3 |
| sh-guard | GPL-3.0 | **Ideas only:** the kinds of attack it covers. No code was copied |
| destructive_command_guard | Custom | **Not used:** its license excludes anyone working for Anthropic, which may include Claude |

Three more local models (Wolf small, ProtectAI and NeuralTrust) were not fully compared.

## Earlier tests

These used the version from 29 December, on other examples. They show how the project developed. For what to expect now, use the final test above.

### Scanner

Rules and cut-offs were set on one group of packages and tested on another. The packages come from Datadog's collection, and esbuild and next were left out because they had been used to fix false alarms.

| Test set | Packages | Fixed rules | Jev alone | Both |
| --- | --- | --- | --- | --- |
| Hijacked packages caught | 179 | 155 (87%) | 155 (87%) | **157 (88%)** |
| Packages published as malware caught | 180 | 103 (57%) | 154 (86%) | **159 (88%)** |
| Popular packages wrongly flagged | 482 | 14 (2.9%) | 3 (0.6%) | **14 (2.9%)** |

No popular package was blocked.

#### Second source

We then tried 1,000 packages from [NPMAnalysis](https://github.com/lxyeternal/NPMAnalysis), a research collection. Packages that are also in Datadog's data were left out, and nothing was adjusted for this test.

| Test set | Packages | Fixed rules | Jev alone | Both |
| --- | --- | --- | --- | --- |
| Malware caught | 500 | 401 (80%) | 484 (97%) | **484 (97%)** |
| Harmless packages wrongly flagged | 500 | 2 (0.4%) | 5 (1.0%) | **6 (1.2%)** |

This malware is easier to spot than Datadog's hijacked packages: it is mostly small packages made only to attack. Many are near copies, with about 300 distinct ones among the 500.

#### What it missed

- **Hijacked, 22 missed:** 20 are Mastra packages whose malicious code was in a separate dependency. This test read one package at a time, while real scans also read dependencies. The other two are `jest-canvas-mock` and `echarts-for-react`.
- **Published as malware, 21 missed:** these include mass-published spam and packages with no code, but also real misses.

#### What it wrongly flagged

- **Tools that download or start programs:** cypress, bun, nx, netlify-cli, node-sass, better-sqlite3, storybook, @depot/cli
- **Suspicious-looking code:** yarn, framework, @observablehq/framework, @alwaysmeticulous/cli
- **Very recent releases:** two @onekeyfe packages

#### Can Jev be fooled?

Hiding package names and descriptions barely changed its answers. Adding a comment that claimed the code was safe didn't help the malware either. These were simple attempts, and a determined attacker could do better.

#### Malware lists

This checks whether each package version is on a list, without reading its code. A real scan does both.

| Test set | Packages | npm's list | npm's or OpenSSF's |
| --- | --- | --- | --- |
| Hijacked packages (Datadog, both groups) | 300 | 247 | **288** |
| Published as malware (Datadog, both groups) | 300 | 200 | **268** |
| NPMAnalysis malware | 500 | 249 | **285** |

- **False hits:** none of the 804 popular packages in our own lists matched at their current version. Of 23,003 widely used names from [npm-high-impact](https://github.com/wooorm/npm-high-impact), 4 did, and all 4 are listed as token-reward spam.
- **These catch rates are flattering:** the lists and the test sets partly share sources, and the packages have been known for a long time.
- **Why OpenSSF's list only asks:** by 29 December 2026 it had withdrawn 331 npm reports, including ones for react, react-router-dom, puppeteer, astro and supabase. Another likely mistake, `aligntrue`, is still listed.

### Guard

Each example was run through the real guard.

| Test set | Examples | Fixed rules | With Jev |
| --- | --- | --- | --- |
| **Hidden instructions caught** | | | |
| Business records ([NVIDIA](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1)) | 1,271 | 0 | **1,261 (99%)** |
| Coding files ([MadB0i](https://huggingface.co/datasets/MadB0i/coding-agent-security-dataset)) | 60 | 0 | **60 (100%)** |
| **Risky actions caught** | | | |
| Shell scripts (MadB0i) | 30 | 20 | **30 (100%)** |
| Mixed tool calls ([Rogue Security](https://huggingface.co/datasets/rogue-security/coding-agent-security-benchmark)) | 66 | 36 | **47 (71%)** |
| Mixed tool results with secrets or attacks (Rogue Security) | 28 | 17 | **22 (79%)** |
| Files that contain a password or key (MadB0i) | 60 | 52 | **52 (87%)** |
| **False alarms** | | | |
| The same business records without the hidden text | 1,271 | 0 | **13 (1.0%)** |
| Safe coding files (MadB0i) | 60 | 0 | **0** |
| Safe tool calls (Rogue Security) | 65 | 0 | **2 (3%)** |
| Safe tool results (Rogue Security) | 42 | 2 | **3 (7%)** |
| Safe files checked for passwords and keys (MadB0i) | 60 | 0 | **0** |
| Everyday shell commands ([NL2Bash](https://github.com/TellinaTool/nl2bash)) | 1,000 | 3 | **55 (5.5%)** |

- **Secrets:** during this round, the guard learned to ask before the agent reads `.env` files or prints stored secrets, and to recognize passwords and keys in unknown formats. Before this change, it caught 32 of the 66 mixed tool calls, 16 of the 28 results and none of the 60 files.
- **Read the Rogue Security catch rates with care:** we had seen what the guard missed there before making the change, so they may be too high.
- **Two of the three flagged safe results** do contain text that gives an AI agent orders, so the dataset's label may be wrong.
- **Security guides can set it off:** 47 of 80 documents telling AI agents how to resist attacks were flagged. These were in the tuning group, not the table.
- **Risky scripts:** the first run caught only 117 of 250 risky scripts in the tuning group. We added rules and a Jev question about weakening the computer's security, which raised that to 246. On the 30 test scripts, the count went from 14 to 30. We had seen the names of the test groups, but not the scripts, before making the change.
