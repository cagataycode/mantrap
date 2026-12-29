# Results

Measured on 2026-12-29 with Jev 1.14.0. Rules and cut-offs were set on one group of packages and tested on another. "Caught" means blocked or sent for review.

| Test set | Packages | Fixed rules | Jev alone | Both |
| --- | --- | --- | --- | --- |
| Hijacked packages caught | 179 | 155 (87%) | 155 (87%) | **157 (88%)** |
| Packages published as malware caught | 180 | 103 (57%) | 154 (86%) | **159 (88%)** |
| Popular packages wrongly flagged | 482 | 14 (2.9%) | 3 (0.6%) | **14 (2.9%)** |

No popular package was blocked.

## What it missed

- **Hijacked, 22 missed:** 20 are Mastra packages whose malicious code was in a separate dependency. This test read one package at a time, while real scans also read dependencies. The other two are `jest-canvas-mock` and `echarts-for-react`.
- **Published as malware, 21 missed:** these include mass-published spam and packages with no code, but also real misses.

## What it wrongly flagged

- **Tools that download or start programs:** cypress, bun, nx, netlify-cli, node-sass, better-sqlite3, storybook, @depot/cli
- **Suspicious-looking code:** yarn, framework, @observablehq/framework, @alwaysmeticulous/cli
- **Very recent releases:** two @onekeyfe packages

## Can Jev be fooled?

Hiding package names and descriptions barely changed its answers. Adding a comment that claimed the code was safe didn't help the malware either. These were simple attempts, and a determined attacker could do better.

## How far to trust this

- An OK does not prove that a package is safe.
- The malware comes from [Datadog's dataset](https://github.com/DataDog/malicious-software-packages-dataset), found largely by one tool. Results on other malware may differ.
- npm's own malware list was not used in the test. Real scans check it.
- esbuild and next were left out, because they had been used to fix false alarms.
- Dependencies need a higher Jev score to be flagged (0.7, not the 0.4 used above). At 0.7, Jev alone caught 154 hijacked packages and 117 published as malware, and flagged no popular ones.
- The agent guard has no accuracy figure. Its Jev questions were only tried on 42 hand-written examples.
