# Results

Measured on 2026-12-29 with Jev 1.14.0.

## Package scanner

Rules and cut-offs were set on one group of packages and tested on another. "Caught" means blocked or sent for review.

| Test set | Packages | Fixed rules | Jev alone | Both |
| --- | --- | --- | --- | --- |
| Hijacked packages caught | 179 | 155 (87%) | 155 (87%) | **157 (88%)** |
| Packages published as malware caught | 180 | 103 (57%) | 154 (86%) | **159 (88%)** |
| Popular packages wrongly flagged | 482 | 14 (2.9%) | 3 (0.6%) | **14 (2.9%)** |

No popular package was blocked.

### Second source

We then tried 1,000 packages from [NPMAnalysis](https://github.com/lxyeternal/NPMAnalysis), a research collection. Packages that are also in Datadog's data were left out, and nothing was adjusted for this test.

| Test set | Packages | Fixed rules | Jev alone | Both |
| --- | --- | --- | --- | --- |
| Malware caught | 500 | 401 (80%) | 484 (97%) | **484 (97%)** |
| Harmless packages wrongly flagged | 500 | 2 (0.4%) | 5 (1.0%) | **6 (1.2%)** |

This malware is easier to spot than Datadog's hijacked packages: it is mostly small packages made only to attack. Many are near copies, with about 300 distinct ones among the 500.

### What it missed

- **Hijacked, 22 missed:** 20 are Mastra packages whose malicious code was in a separate dependency. This test read one package at a time, while real scans also read dependencies. The other two are `jest-canvas-mock` and `echarts-for-react`.
- **Published as malware, 21 missed:** these include mass-published spam and packages with no code, but also real misses.

### What it wrongly flagged

- **Tools that download or start programs:** cypress, bun, nx, netlify-cli, node-sass, better-sqlite3, storybook, @depot/cli
- **Suspicious-looking code:** yarn, framework, @observablehq/framework, @alwaysmeticulous/cli
- **Very recent releases:** two @onekeyfe packages

### Can Jev be fooled?

Hiding package names and descriptions barely changed its answers. Adding a comment that claimed the code was safe didn't help the malware either. These were simple attempts, and a determined attacker could do better.

### Malware lists

This checks whether each package version is on a list, without reading its code. A real scan does both.

| Test set | Packages | npm's list | npm's or OpenSSF's |
| --- | --- | --- | --- |
| Hijacked packages (Datadog, both groups) | 300 | 247 | **288** |
| Published as malware (Datadog, both groups) | 300 | 200 | **268** |
| NPMAnalysis malware | 500 | 249 | **285** |

- **False hits:** none of the 804 popular packages in our own lists matched at their current version. Of 23,003 widely used names from [npm-high-impact](https://github.com/wooorm/npm-high-impact), 4 did, and all 4 are listed as token-reward spam.
- **These catch rates are flattering:** the lists and the test sets partly share sources, and the packages have been known for a long time.
- **Why OpenSSF's list only asks:** it had withdrawn 331 npm reports by 2026-12-29, including ones for react, react-router-dom, puppeteer, astro and supabase. Another likely mistake, `aligntrue`, is still listed.

## Agent guard

Each example was run through the real guard. "Caught" means that it refused, asked you, or warned the agent.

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

- **Secrets:** the guard now asks before the agent reads `.env` files or prints stored secrets, and recognizes passwords and keys in unknown formats. Before this change, it caught 32 of the 66 mixed tool calls, 16 of the 28 results and none of the 60 files.
- **Read the Rogue Security catch rates with care:** we had seen what the guard missed there before making the change, so they may be too high.
- **False alarms stayed about the same:** 52 of the 1,000 everyday commands before the change, and 55 after. Few of them touch secret files, so expect extra questions if your agent often reads `.env`.
- **Still missed:** secrets in some file types, such as database seed files and Apple settings files.
- **Two of the three flagged safe results** do contain text that gives an AI agent orders, so the dataset's label may be wrong.
- **Files on your computer get fixed rules only,** because their text is not sent to Jev. On 540 coding files with hidden instructions, the rules alone caught 109 (20%).
- **Security guides can set it off:** 47 of 80 documents telling AI agents how to resist attacks were flagged. These were in the tuning group, not the table.
- **Risky scripts:** the first run caught only 117 of 250 risky scripts in the tuning group. We added rules and a Jev question about weakening the computer's security, which raised that to 246. On the 30 test scripts, the count went from 14 to 30. We had seen the names of the test groups, but not the scripts, before making the change.
- Most examples are written from templates, so expect lower numbers in real use. Installs inside commands were not scanned in this test.

## How far to trust this

- An OK does not prove that a package is safe.
- The first test's malware comes from [Datadog's dataset](https://github.com/DataDog/malicious-software-packages-dataset), found largely by one tool.
- Known malware may have been part of what Jev learned from. New attacks could be harder.
- The malware lists were not used in the accuracy tables. Real scans check them.
- esbuild and next were left out, because they had been used to fix false alarms.
- Dependencies need a higher Jev score to be flagged (0.7, not the 0.4 used above). At 0.7, Jev alone caught 154 hijacked packages and 117 published as malware, and flagged no popular ones.
- The guard has not been measured in a live Claude Code session.
