# Next steps

Updated on 30 December 2026. [The newest test](docs/results.md#newest-test) shows how well Mantrap does now.

## Ideas, most useful first

1. Use the guard in longer live Claude Code sessions, with Jev on. So far there was only a short test with the fixed rules.
2. Catch more hidden instructions in local files: 58% with the local model, 33% without. This probably needs a better local model, because more rules add little.
3. Ask about more risky actions. Force pushes (34 of 46) and uploads of ordinary files (75 of 92) are missed most.
4. Cut the false alarms on popular Python packages (2.2%, against 0.6% on npm).
5. Scan packages that a script file on disk installs. Today only installs in the command itself are scanned.

**Before tuning again, collect new test data.** The final examples have now been used once. If you adjust the rules to them, they no longer show how well the rules do on new cases.

## Repeat the final test

```sh
npm test
work/fresh-test/run.sh . again     # uses your Jev key
```

Results land in `work/fresh-test/`. Files from the earlier runs start with `old.` and `new.`.

## The `work` folder

This folder holds the test data. Git ignores it, so a fresh clone won't have it. Sources and licenses are in `work/heldout/README.md`.

- `heldout/`: the final examples. It includes GPL rows from nl2bash, so never copy rows into Mantrap.
- `detector/`: scores of the local models, without the file text.

Left out, and how to get it:

- **Malicious packages:** only their names are here. For the package part of `run.sh`, clone `github.com/lxyeternal/npmanalysis` and `github.com/DataDog/malicious-software-packages-dataset`, and set `NPMANALYSIS` and `DATADOG` to those folders. The scripts read samples in memory. Never unpack or run them.
- **12 real malicious skill files:** take them from ProtectSkills/MaliciousSkillBench on Hugging Face; the revision is in the README.
