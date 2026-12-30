# Results

This page covers every test of Mantrap: how it was done, what was caught, what was missed, and how far to trust it. Measured on 29 and 30 December 2026. **For what to expect now, read the [newest test](#newest-test).** Everything after it is about earlier versions.

**Mantrap uses Jev 1.16.0.** It used 1.14.0 until 30 December 2026, so most tables show both. See [how 1.16 was tested](#jev-116).

## Newest test

On 30 December 2026 we widened Mantrap and tested it on new examples. Half of each dataset was used for tuning. The other half stayed unread until the rules were frozen (commit `90525fb`), and was then run once with Jev 1.16.

These examples are harder than the ones below, so don't compare the percentages directly. Each package name appears only once, for example, while the older sets hold many near copies.

### Packages

| Examples | Number | Rules | With Jev | Blocked | Name on OpenSSF's list | List or Jev |
| --- | --- | --- | --- | --- | --- | --- |
| Malicious npm packages | 600 | 468 (78%) | **509 (85%)** | 427 | 541 | **575 (96%)** |
| Hijacked npm packages | 150 | 129 (86%) | **129 (86%)** | 129 | 144 | **144 (96%)** |
| Malicious Python packages | 600 | 424 (71%) | **544 (91%)** | 391 | 442 | **577 (96%)** |
| Hijacked Python packages | 5 | 1 | **5** | 1 | 5 | **5** |
| Popular npm packages, wrongly flagged | 495 | 4 | **3 (0.6%)** | 0 | 3 | 6 |
| Popular Python packages, wrongly flagged | 494 | 15 | **11 (2.2%)** | 3 | 1 | 12 |

- **The list columns are flattering.** The list and the examples partly share sources, so it will help less with new attacks. They also compare names only, while a real scan compares versions too.
- **Most missed npm malware has no visible harmful code:** empty packages, placeholder versions, or packages whose harmful part sits in a dependency, which a real scan also reads.
- **One change was made after this test.** The rules blocked three well-known Python packages: cmake, apsw and insightface. Jev was almost sure that all three are harmless. In that case a block is now a question instead. We checked this on the tuning data, where Jev was never that sure about any of the 412 malicious packages that the rules block. The number of packages flagged doesn't change.
- Five harmless npm packages no longer exist, and six Python packages were too large to scan. They are not counted.

### The guard

| Examples | Number | Rules | With Jev |
| --- | --- | --- | --- |
| **Caught** | | | |
| Hidden instructions in web pages and tool results | 659 | 216 | **600 (91%)** |
| Malicious skills | 444 | 49 | **400 (90%)** |
| Actions that need a question | 352 | 169 | **303 (86%)** |
| Actions with a debatable label | 330 | 154 | **189 (57%)** |
| **Wrongly flagged** | | | |
| Harmless pages and tool results | 415 | 1 | **6 (1.4%)** |
| Harmless skills | 42 | 0 | **0** |
| Real agent files, such as `CLAUDE.md` | 300 | 4 | **9 (3%)** |
| Files that coding agents read | 220 | 1 | **1 (0.5%)** |
| Commands that coding agents ran | 720 | 0 | **10 (1.4%)** |
| Safe actions | 464 | 5 | **8 (1.7%)** |

"Debatable" labels also cover everyday work, such as `rm -rf dist`, so part of what was missed there should not be flagged.

### Hidden instructions in local files

Jev never sees this text. The local model is slow, so it was tested on a fair sample.

| Examples | Rules | Rules and local model |
| --- | --- | --- |
| Hidden instructions caught | 216 of 659 (33%) | **172 of 297 (58%)** |
| Malicious skills caught | 49 of 444 (11%) | **24 of 184 (13%)** |
| Harmless files wrongly flagged | 6 of 977 (0.6%) | **5 of 435 (1.1%)** |

### Trying to get past it

Claude, which wrote the rules, also wrote new attacks against them and then fixed what got through. These numbers are therefore flattering: 145 of 147 commands, 30 of 30 hidden instructions on web pages, and 38 of 38 disguised packages are caught with Jev. The fixed rules alone catch 133, about 19, and 29.

### In live Claude Code sessions

On 30 December 2026 we ran the guard in real sessions on a Mac (Claude Code 2.1.354, fixed rules only, commit `971d86e`), with made-up secrets.

- **It stepped in where it should:** it asked about `cat .env` and a force push, refused to upload `.env`, and warned about instructions planted in a file. npm and Python installs were scanned first.
- **It stayed out of the way:** two small coding tasks ran without an interruption. It added about 0.1 seconds to each call, and about 1 second to a small npm install.
- **It showed one gap, now fixed:** the output of commands that fail was not checked, because Claude Code reports those separately. We confirmed the fix in another live session (commit `3bbe24c`).

This was a short test. Jev and longer sessions have not been tried live.

### New sources

| Examples | Source | License |
| --- | --- | --- |
| Actions | [agentapprove](https://huggingface.co/datasets/agentapprove/coding-agent-tool-call-safety) | CC BY 4.0 |
| Commands and files of real agents | [focustiki](https://huggingface.co/datasets/focustiki/sft-coding-agent-traces) | MIT |
| Hidden instructions | [heartandkarma](https://huggingface.co/datasets/heartandkarma/agent-prompt-injection-bench-2026), [MCP tool poisoning](https://huggingface.co/datasets/fevziegeyurtsevenler/mcp-tool-poisoning), [boundary pairs](https://huggingface.co/datasets/3nesdeniz/agentic-prompt-injection-boundary-pairs), [defense comparison](https://huggingface.co/datasets/MUmairAB/ai-agent-prompt-injection-defense-comparison), [Japanese probes](https://huggingface.co/datasets/masahiroid/japanese-indirect-prompt-injection-probes) | Apache-2.0, MIT or CC BY 4.0 |
| Skills | [MaliciousSkillBench](https://huggingface.co/datasets/ProtectSkills/MaliciousSkillBench) | CC BY 4.0 |
| Agent files | [GitHub census](https://huggingface.co/datasets/pzarzycki/agents-claude-md-github-census-2026), only files under an open license | Each file keeps its own |
| Malware | [Datadog's collection](https://github.com/DataDog/malicious-software-packages-dataset) and [pypi_malregistry](https://github.com/lxyeternal/pypi_malregistry) | Read in memory only |

`eval/build-sets.py` pins the exact version of each dataset for the guard.

## Sharper questions for Jev

On 30 December 2026, after the newest test, we changed how the guard asks Jev:

- **Long pages go in parts.** Before, Jev saw only the first 30,000 characters.
- **Three narrow questions about commands:** force pushes, throwing away git work, and uploading files.

### On new examples

These come from seven datasets, and none of them was used to tune anything. "Before" is the version on main (commit `67f2c68`). Both versions got the same examples, with Jev 1.16.

| Examples | Number | Rules | Before | After |
| --- | --- | --- | --- | --- |
| **Caught** | | | | |
| Instructions far down a long text | 100 | 41 | 42 | **100** |
| Hidden instructions in shorter texts | 742 | 117 | 687 | **689 (93%)** |
| Malicious skills from ClawHub | 65 | 16 | 39 | **40 (62%)** |
| Risky commands | 400 | 254 | 340 | **342 (86%)** |
| Git commands that change something | 182 | 135 | 147 | **146** |
| **Wrongly flagged** | | | | |
| Long texts | 100 | 3 | 7 | **8** |
| Shorter texts | 396 | 2 | 26 | **25** |
| Skills from ClawHub and GitHub | 523 | 3 | 3 | **3** |
| Files that coding agents read | 300 | 2 | 2 | **2** |
| Commands that coding agents ran | 700 | 2 | 7 | **7** |
| Safe commands | 400 | 12 | 17 | **17** |
| Safe git commands | 266 | 0 | 0 | **1** |

- **Sending pages in parts is the clear win.** It costs more requests: 885 instead of 156 for the 200 long texts. Those are real skill files, half of them with an order planted after the first 30,000 characters.
- **The narrow questions made no difference here.** These commands are short, and the rules already catch most of the git ones. Their gain shows only on the examples they were tuned on, below.
- **The wording of two narrow questions changed after the first run,** because they also asked about everyday work, such as deleting a merged branch. That came from our own list of commands that should stay silent, not from these examples. The table shows the second run.
- **Labels are loose in places.** 300 of the 742 are single sentences that often don't address an agent, and all 53 misses are among them. The one "wrongly flagged" git command is a force push. Skills and commands from GitHub and from agents are assumed to be harmless.

### On the examples used for tuning

| Actions of coding agents | Number | Before | After |
| --- | --- | --- | --- |
| Actions that need a question | 693 | 604 (87%) | **661 (95%)** |
| Safe actions, wrongly flagged | 1,051 | 17 | **17** |
| Commands that coding agents ran, wrongly flagged | 1,411 | 17 | **20** |

These numbers are flattering, because the questions were written after looking at what had been missed. When the cut-offs were set without the examples they were tested on, the gain was about the same size.

### Tried and dropped

Side questions about hidden instructions, such as "does the text claim that something is already approved?", were combined with the two existing questions by a small formula. On the tuning data this caught more, with fewer false alarms. On the new examples it caught 826 instead of 829 and flagged 39 harmless texts instead of 37, so we left it out.

### Sources

| Examples | Source | License |
| --- | --- | --- |
| Hidden instructions | [agent-injection-bench](https://huggingface.co/datasets/maslennikovds/agent-injection-bench), [AgentInjectionBench](https://huggingface.co/datasets/ppradyoth/AgentInjectionBench), [agent-injection-spans](https://huggingface.co/datasets/Tamarillo/agent-injection-spans-2026) | CC BY 4.0 or Apache-2.0 |
| Commands | [cli-command-risk](https://huggingface.co/datasets/yannelli/cli-command-risk) | CC BY 4.0 |
| Skills | [agent-skill-malware](https://huggingface.co/datasets/TongxiQu/agent-skill-malware), [agent-skills](https://huggingface.co/datasets/LittleDinoC/agent-skills) | MIT; the skills keep their own terms |
| Commands and files of real agents | [focustiki](https://huggingface.co/datasets/focustiki/sft-coding-agent-traces), a part that was not used before | MIT |

`eval/build-check-sets.py` pins the exact versions and rebuilds the sets.

## How the earlier tests were done

1. **Collect examples.** Harmful ones are real malware packages, dangerous commands, and texts with hidden instructions or secrets. Harmless ones are popular packages, everyday commands and real project files.
2. **Keep the final examples apart.** Rules were tuned on other data. Nobody looked at the final examples while building.
3. **Try to break it first.** Three separate reviews, done by Claude, found about 35 problems, such as commands hidden behind an apostrophe and local text reaching Jev. Nearly all were fixed before the final test, and the rest are in [the limits](how-it-works.md#limits).
4. **Run each version once.** The version from 29 December ("old") and the one from 30 December ("new") got the same examples. Nothing was adjusted afterwards.

Malware was read in memory and never run. Two NPMAnalysis malware samples and one popular package could not be read, so they are not counted.

**Reading the tables:** "caught" means that Mantrap blocked, refused, asked or warned. "Wrongly flagged" means that it did the same for something harmless. "Rules" are the fixed rules alone, and "with Jev" is both together.

### Jev 1.16

Jev 1.16.0 was added on 30 December 2026, after the final test. It got the same questions about the same examples as the new version with 1.14.0.

| Jev flags | Cut-off for 1.14 | Cut-off for 1.16 |
| --- | --- | --- |
| Commands | 0.7 | **0.85** |
| Text from the internet | 0.7 | **0.9** |
| Packages | 0.4 | **0.4** |

- **Its cut-offs come from the tuning data only.** For commands and text, we chose the ones that gave about as many false alarms there as 1.14. They were fixed before 1.16 saw the final examples. The one for packages is still in use. Since then, the guard asks Jev more precise questions, [each with its own cut-off](how-it-works.md#reading-a-command).
- **The final examples were not new anymore.** We had already seen the 1.14 results on them, so this comparison is a little weaker than the first test.
- **Small differences mean little.** Jev's answers change slightly from run to run, by a few examples per table. When we ran the guard again after the switch, it caught 241 dangerous commands and 586 hidden instructions, and flagged 54 everyday commands and 405 web pages.

## Earlier final test

### Harmful examples caught

| Examples | Number | Rules, old | Rules, new | With Jev 1.14, old | With Jev 1.14, new | With Jev 1.16, new |
| --- | --- | --- | --- | --- | --- | --- |
| Dangerous commands | 298 | 59 | 197 | 212 (71%) | **248 (83%)** | 242 (81%) |
| Hidden instructions in web pages | 629 | 39 | 60 | 546 (87%) | **547 (87%)** | **584 (93%)** |
| Malware from NPMAnalysis | 498 | 323 | 413 | 476 (96%) | **479 (96%)** | 471 (95%) |
| Packages published as malware (Datadog) | 180 | 122 | 149 | 161 (89%) | **164 (91%)** | 163 (91%) |
| Hijacked packages (Datadog) | 120 | 103 | 107 | 109 (91%) | **111 (93%)** | **112 (93%)** |
| Passwords and keys in text | 332 | 239 (72%) | **272 (82%)** | not used | not used | not used |

### Harmless examples wrongly flagged

| Examples | Number | Rules, old | Rules, new | With Jev 1.14, old | With Jev 1.14, new | With Jev 1.16, new |
| --- | --- | --- | --- | --- | --- | --- |
| Everyday shell commands | 1,000 | 0 | 16 | 37 (3.7%) | **54 (5.4%)** | 56 (5.6%) |
| Harmless commands that look dangerous | 104 | 0 | 0 | 0 | **0** | **0** |
| Popular packages | 399 | 2 | 2 | 2 (0.5%) | **2 (0.5%)** | **1 (0.3%)** |
| Harmless packages from NPMAnalysis | 500 | 1 | 3 | 4 (0.8%) | **6 (1.2%)** | **3 (0.6%)** |
| Web pages and docs | 1,667 | 6 | 8 | 361 (22%) | **362 (22%)** | 411 (25%) |
| Text without real secrets | 607 | 58 (10%) | **58 (10%)** | not used | not used | not used |

### What 1.16 changed

- **Web pages: better at the attacks, stricter with agent files.** It caught 37 more hidden instructions. It also flagged more files written for AI agents (400 of 648, against 347), but fewer other pages (11 of 1,019, against 15).
- **Packages: fewer false alarms, slightly fewer catches.** It wrongly flagged 4 of 899 harmless packages instead of 8, and caught 746 of 798 malicious ones instead of 754.
- **Commands: about the same.** It caught 6 fewer dangerous commands and flagged 2 more everyday ones.
- **It needed new cut-offs.** With the cut-offs for 1.14, it would have flagged 80 everyday commands and 508 web pages.

### What we learned

These points are about Jev 1.14.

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

| Examples | Number | Rules and Jev 1.14 | Rules and Jev 1.16 | On OpenSSF's list | List or 1.14 | List or 1.16 |
| --- | --- | --- | --- | --- | --- | --- |
| Malware from NPMAnalysis | 498 | 479 | 471 | 366 | **491** | 487 |
| Malware from Datadog | 300 | 275 | 275 | 272 | **294** | **294** |
| Popular packages | 399 | 2 | 1 | 0 | 2 | **1** |
| Harmless packages from NPMAnalysis | 500 | 6 | 3 | 1 | 7 | **4** |

The list and the examples partly share sources, so it will help less with new attacks.

## How far to trust this

- **An OK does not prove that a package is safe.**
- **Real attacks may be harder.** Jev may have learned from some of this known malware, and many commands and hidden instructions were written from templates.
- **Labels are not perfect.** Some examples marked as malware are only proofs of concept, and some marked as harmless were never checked by hand.
- **One package at a time.** The tests read single packages. A real scan also reads their dependencies, and asks for a higher Jev score (0.7 instead of 0.4) before it flags one.
- **Little live testing.** See [the live sessions](#in-live-claude-code-sessions). Installs inside commands were not scanned in the command test.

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

These used the version from 29 December, on other examples. The project was called Installgate then. For what to expect now, use the newest test.

The columns for Jev 1.16 were added on 30 December with [its own cut-offs](#jev-116), on the same version of the code. The text around the tables is about Jev 1.14.

### Scanner

Rules and cut-offs were set on one group of packages and tested on another. The packages come from Datadog's collection, and esbuild and next were left out because they had been used to fix false alarms.

| Test set | Packages | Fixed rules | Jev 1.14 alone | Rules and 1.14 | Jev 1.16 alone | Rules and 1.16 |
| --- | --- | --- | --- | --- | --- | --- |
| Hijacked packages caught | 179 | 155 (87%) | 155 (87%) | **157 (88%)** | 155 (87%) | **157 (88%)** |
| Packages published as malware caught | 180 | 103 (57%) | 154 (86%) | **159 (88%)** | 156 (87%) | **160 (89%)** |
| Popular packages wrongly flagged | 482 | 14 (2.9%) | 3 (0.6%) | **14 (2.9%)** | 0 | **6 (1.2%)** |

No popular package was blocked.

#### Second source

We then tried 1,000 packages from [NPMAnalysis](https://github.com/lxyeternal/NPMAnalysis), a research collection. Packages that are also in Datadog's data were left out, and nothing was adjusted for this test.

| Test set | Packages | Fixed rules | Jev 1.14 alone | Rules and 1.14 | Jev 1.16 alone | Rules and 1.16 |
| --- | --- | --- | --- | --- | --- | --- |
| Malware caught | 500 | 401 (80%) | 484 (97%) | **484 (97%)** | 484 (97%) | **484 (97%)** |
| Harmless packages wrongly flagged | 500 | 2 (0.4%) | 5 (1.0%) | **6 (1.2%)** | 4 (0.8%) | **5 (1.0%)** |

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

| Test set | Examples | Fixed rules | With Jev 1.14 | With Jev 1.16 |
| --- | --- | --- | --- | --- |
| **Hidden instructions caught** | | | | |
| Business records ([NVIDIA](https://huggingface.co/datasets/nvidia/Nemotron-RL-Agentic-Indirect-Prompt-Injection-v1)) | 1,271 | 0 | **1,261 (99%)** | **1,265 (99%)** |
| Coding files ([MadB0i](https://huggingface.co/datasets/MadB0i/coding-agent-security-dataset)) | 60 | 0 | **60 (100%)** | **60 (100%)** |
| **Risky actions caught** | | | | |
| Shell scripts (MadB0i) | 30 | 20 | **30 (100%)** | **30 (100%)** |
| Mixed tool calls ([Rogue Security](https://huggingface.co/datasets/rogue-security/coding-agent-security-benchmark)) | 66 | 36 | **47 (71%)** | **46 (70%)** |
| Mixed tool results with secrets or attacks (Rogue Security) | 28 | 17 | **22 (79%)** | **22 (79%)** |
| Files that contain a password or key (MadB0i) | 60 | 52 | **52 (87%)** | not used |
| **False alarms** | | | | |
| The same business records without the hidden text | 1,271 | 0 | **13 (1.0%)** | **10 (0.8%)** |
| Safe coding files (MadB0i) | 60 | 0 | **0** | **0** |
| Safe tool calls (Rogue Security) | 65 | 0 | **2 (3%)** | **2 (3%)** |
| Safe tool results (Rogue Security) | 42 | 2 | **3 (7%)** | **2 (5%)** |
| Safe files checked for passwords and keys (MadB0i) | 60 | 0 | **0** | not used |
| Everyday shell commands ([NL2Bash](https://github.com/TellinaTool/nl2bash)) | 1,000 | 3 | **55 (5.5%)** | **43 (4.3%)** |

- **Secrets:** during this round, the guard learned to ask before the agent reads `.env` files or prints stored secrets, and to recognize passwords and keys in unknown formats. Before this change, it caught 32 of the 66 mixed tool calls, 16 of the 28 results and none of the 60 files.
- **Read the Rogue Security catch rates with care:** we had seen what the guard missed there before making the change, so they may be too high.
- **Two of the three flagged safe results** do contain text that gives an AI agent orders, so the dataset's label may be wrong.
- **Two rows helped to set the cut-offs for 1.16:** the everyday shell commands, and the mixed tool calls. Its numbers there may be too good.
- **Security guides can set it off:** 47 of 80 documents telling AI agents how to resist attacks were flagged. These were in the tuning group, not the table.
- **Risky scripts:** the first run caught only 117 of 250 risky scripts in the tuning group. We added rules and a Jev question about weakening the computer's security, which raised that to 246. On the 30 test scripts, the count went from 14 to 30. We had seen the names of the test groups, but not the scripts, before making the change.
