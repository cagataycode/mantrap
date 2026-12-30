# Next steps

Updated on 30 December 2026. All five improvements are reviewed, tested on fresh data and merged into `main`. See [the results](docs/results.md).

## Ideas, most useful first

1. Try the guard in a live Claude Code session. So far only its input and output were tested.
2. Cut the false alarms on agent rule files from the web, such as CLAUDE.md. Jev flags about half of them.
3. Let the command rules read script files that are already on disk.
4. Ask fewer questions about broad deletes and other everyday commands (5.4% are flagged with Jev).

The fresh data has now been used once. Collect new data before tuning on what it showed.

## Run the tests

```sh
npm test
work/fresh-test/run.sh . again     # repeats the fresh-data test; uses your Jev key
```

Results land in `work/fresh-test/`. The last runs start with `old.` and `new.`.

## The `work` folder

It stays on this computer; git ignores it. Sources and licenses are in `work/heldout/README.md`.

- `heldout/`: the fresh test data. It includes GPL rows from nl2bash, so never copy rows into Installgate.
- `detector/`: scores of the local models, without the file text.

Left out, and how to get it:

- **Malicious packages:** only their names are here. For the package part of `run.sh`, clone `github.com/lxyeternal/npmanalysis` and `github.com/DataDog/malicious-software-packages-dataset`, and set `NPMANALYSIS` and `DATADOG` to those folders. The scripts read samples in memory. Never unpack or run them.
- **12 real malicious skill files:** take them from ProtectSkills/MaliciousSkillBench on Hugging Face; the revision is in the README.
