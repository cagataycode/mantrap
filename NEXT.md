# Next steps

Updated on 30 December 2026. [The newest test](docs/results.md#newest-test) shows how well Mantrap does now.

## Ideas, most useful first

1. Use the guard in longer live Claude Code sessions, with Jev on. So far there was only a short test with the fixed rules.
2. Catch more hidden instructions in local files: 58% with the local model, 33% without. This probably needs a better local model, because more rules add little.
3. Test the narrow questions about force pushes, discarded git work and uploads on new, realistic agent commands. The [new examples](docs/results.md#sharper-questions-for-jev) had too few long commands to show whether they help.
4. Cut the false alarms on popular Python packages (2.2%, against 0.6% on npm).
5. Add rules for PowerShell. Today even deleting the home folder or running encoded text gets past them.
6. Read what `make` runs, as the guard already does for script files and `npm run`.

**Before tuning again, collect new test data.** All final examples have now been used, the older and the newest ones. If you adjust the rules to them, they no longer show how well the rules do on new cases.

## Repeat the newest test

[eval/README.md](eval/README.md) has the commands.

- **Guard:** `eval/build-sets.py` names the nine datasets and their versions, and rebuilds the sets. Give it the older examples from `work/`, so that it leaves them out as before.
- **Packages:** the names are in `eval/sets/`, in the `.tune` and `.final` lists. Malware comes from commit `c8768edd` of Datadog's collection and commit `b85fe774` of pypi_malregistry. Popular packages are scanned at their current version, so results can shift.

## Repeat the earlier final test

```sh
npm test
work/fresh-test/run.sh . again     # uses your Jev key
```

Results land in `work/fresh-test/`. Files from the earlier runs start with `old.` and `new.`.

## The `work` folder

This folder holds the older test data. Git ignores it, so a fresh clone won't have it. Sources and licenses are in `work/heldout/README.md`.

- `heldout/`: the final examples. It includes GPL rows from nl2bash, so never copy rows into Mantrap.
- `detector/`: scores of the local models, without the file text.

Left out, and how to get it:

- **Malicious packages:** only their names are here. For the package part of `run.sh`, clone `github.com/lxyeternal/npmanalysis` and `github.com/DataDog/malicious-software-packages-dataset`, and set `NPMANALYSIS` and `DATADOG` to those folders. The scripts read samples in memory. Never unpack or run them.
- **12 real malicious skill files:** take them from ProtectSkills/MaliciousSkillBench on Hugging Face; the revision is in the README.
