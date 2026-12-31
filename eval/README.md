# Repeating the tests

These scripts produced the numbers in [the results](../docs/results.md). They read malware samples in memory and never run them.

**Before you start:** scripts that ask Jev need `TYPESAFE_API_KEY` set in the shell. The examples are not included, so each section says where to get them. All commands run from the main folder.

## Packages

First measure the fixed rules, then ask Jev, then compare:

```sh
node eval/measure-rules.js good names.txt out.json    # popular packages: one name per line
node eval/measure-rules.js mal zips.txt out.json      # malware: one path per line to a zip in Datadog's collection
node eval/ask-jev.js out.json out.jev.json
node eval/compare.js out.jev.json
```

For Python, use `measure-python.js` in the same way, and add `python` at the end of the `ask-jev.js` command.

- Datadog's collection is at [malicious-software-packages-dataset](https://github.com/DataDog/malicious-software-packages-dataset).
- Python malware is in Datadog's collection and in [pypi_malregistry](https://github.com/lxyeternal/pypi_malregistry).
- For NPMAnalysis, clone [its repository](https://github.com/lxyeternal/NPMAnalysis) and use this as the first step:

```sh
node eval/measure-npmanalysis.js path/to/clone eval/sets/npmanalysis.malware.test.txt out.json
```

## The guard

The sets are on Hugging Face and linked in the results. The name is `nemotron`, `madb0i`, `madb0i-secrets` or `rogue`. Rogue Security's set is for non-commercial use only.

```sh
python3 eval/read-guard-sets.py nemotron train.jsonl > examples.jsonl
node eval/measure-guard.js examples.jsonl
node eval/check-guard.js    # a short hand-written check of the guard's questions to Jev
```

The newest sets come from nine other datasets. `build-sets.py` names them, pins their versions and splits each into `tune` and `final`:

```sh
python3 eval/build-sets.py path/to/datasets path/to/sets
JEV_CACHE=answers.jsonl node eval/measure-guard.js path/to/sets/tune.injections.jsonl
```

The check of [Jev's sharper questions](../docs/results.md#sharper-questions-for-jev) uses seven other datasets. Give the script every set that was used before, so that it leaves those examples out:

```sh
python3 eval/build-check-sets.py path/to/datasets path/to/check path/to/sets/*.jsonl
```

`JEV_CACHE` keeps Jev's answers in a file, so a second run asks only about what changed.

## Hidden instructions in local files

```sh
node eval/measure-local.js examples.jsonl                              # fixed rules only
node eval/measure-local.js examples.jsonl ~/.mantrap/local-model   # with the local model, if installed
python3 eval/read-real-files.py eval/sets/real-files.test.txt > real.jsonl    # harmless files, to count false alarms
```

## Passwords and keys

```sh
node eval/measure-secrets.js examples examples.jsonl    # labeled texts
node eval/measure-secrets.js packages names.txt         # real npm packages, one name per line
node eval/measure-secrets.js repos repos.txt            # real GitHub projects, one owner/name per line
```

To take over new formats from a clone of [Gitleaks](https://github.com/gitleaks/gitleaks), run this, then review the changes and run the tests:

```sh
node eval/make-secret-formats.js path/to/clone > new.js && mv new.js src/guard/secret-formats.js
```

## Which examples to use

`sets/` lists the packages and files we used. Tune rules only on the `.dev` and `.tune` lists, and keep the `.test` and `.final` lists for a final check. The `.final` lists were used once, on 30 December 2026. The examples for the guard are not part of this repository. [NEXT.md](../NEXT.md) explains how to repeat both final tests.
