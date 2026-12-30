# Next steps

Paused on 29 December 2026. `main` is the tested version. The branches below are not finished.

## Branches

| Branch | What it adds | State |
| --- | --- | --- |
| `commands` | More rules for dangerous commands | Built, own tests pass |
| `secrets` | 183 key formats from Gitleaks | Built, own tests pass |
| `guarddog` | Package checks based on GuardDog's rules | Built, own tests pass |
| `ossf` | OpenSSF's malware list, with `installgate update` | Built, own tests pass |
| `detector` | Finds orders hidden in local files, with an optional model that runs on this computer | Built, own tests pass |
| `combined` | All five together, plus two fixes | 68 tests pass. Not reviewed, not run on the fresh data |

The two fixes exist only on `combined`: excerpts of local files could reach Jev through the session record, and a package named `constructor` broke the malware lookup. **`main` still has both problems.**

## Early numbers

From data seen while building, so expect lower on fresh data:

- **Malicious packages**, fixed rules only: 149 of 180 caught, was 103. With Jev: 160, was 159.
- **Hidden orders in local files:** 463 of 540 caught, was 109. With the local model: 516. Real files wrongly flagged: 15 of 1,258, was 7.
- **Mixed risky actions**, fixed rules only: 50 of 66 caught, was 36.
- **Real source files wrongly flagged for secrets:** 109 of 150,644, was 346.

## To do

1. Try to break `combined`, and fix what turns up. `work/reviewers/` has test inputs from reviews that stopped partway without findings.
2. Run `combined` once on the fresh data and compare it with the old version, whose run is finished. Keep only what helps.
3. Update `docs/results.md` and `README.md`, then merge into `main`.

Known limits: scripts already on disk aren't read by the command rules, PowerShell rules are thin, and padded files evade some package checks. The larger local models (Horizon, Wolf small, ProtectAI, NeuralTrust) were not fully compared. destructive_command_guard was dropped because of its license.

## Run the tests

```sh
npm test                                   # the version you have checked out
git worktree add ../installgate-combined combined
(cd ../installgate-combined && npm test)
work/fresh-test/run.sh ../installgate-combined new
```

The last command sends the test commands and texts to Jev and uses your key. Results land in `work/fresh-test/`; the old version's start with `old.`.

## The `work` folder

It stays on this computer; git ignores it. Sources and licenses are in `work/heldout/README.md`.

- `heldout/`: the fresh test data. **Don't tune on it.** It includes GPL rows from nl2bash, so never copy rows into Installgate.
- `detector/`: scores of the local models, without the file text.

Left out, and how to get it:

- **Malicious packages:** only their names are here. For the package part of `run.sh`, clone `github.com/lxyeternal/npmanalysis` and `github.com/DataDog/malicious-software-packages-dataset`, and set `NPMANALYSIS` and `DATADOG` to those folders. The scripts read samples in memory. Never unpack or run them.
- **12 real malicious skill files:** take them from ProtectSkills/MaliciousSkillBench on Hugging Face; the revision is in the README.
- **Local model:** on `combined`, `node bin/installgate.js local-model install` (189 MB).
