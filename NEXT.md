# Next steps

Updated on 30 December 2026. The latest improvements are reviewed, tested and merged into `main`. [The results](docs/results.md) show what they changed.

## Ideas, most useful first

1. Try the guard in a live Claude Code session. So far only its input and output were tested.
2. Cut the false alarms on agent rule files from the web, such as CLAUDE.md. Jev flags about half of them.
3. Let the command rules read script files that are already on disk.
4. Ask fewer questions about broad deletes and other everyday commands (5.4% are flagged with Jev).

**Before tuning again, collect new test data.** The final examples have now been used once. If you adjust the rules to them, they no longer show how well the rules do on new cases.

## Repeat the final test

```sh
npm test
work/fresh-test/run.sh . again     # uses your Jev key
```

Results land in `work/fresh-test/`. Files from the earlier runs start with `old.` and `new.`.

## The `work` folder

This folder holds the test data. Git ignores it, so a fresh clone won't have it. Sources and licenses are in `work/heldout/README.md`.

- `heldout/`: the final examples. It includes GPL rows from nl2bash, so never copy rows into Installgate.
- `detector/`: scores of the local models, without the file text.

Left out, and how to get it:

- **Malicious packages:** only their names are here. For the package part of `run.sh`, clone `github.com/lxyeternal/npmanalysis` and `github.com/DataDog/malicious-software-packages-dataset`, and set `NPMANALYSIS` and `DATADOG` to those folders. The scripts read samples in memory. Never unpack or run them.
- **12 real malicious skill files:** take them from ProtectSkills/MaliciousSkillBench on Hugging Face; the revision is in the README.
