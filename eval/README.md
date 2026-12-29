# Measuring

These scripts repeat the tests in [the results](../docs/results.md). Malware samples are read in memory and never run.

```sh
node eval/measure-rules.js good names.txt out.json   # one package name per line
node eval/measure-rules.js mal zips.txt out.json     # one path per line to a zip in Datadog's dataset
node eval/ask-jev.js out.json out.jev.json           # needs TYPESAFE_API_KEY set in the shell
node eval/compare.js out.jev.json
node eval/check-guard.js                             # the guard's Jev questions; also needs the key

# Packages from a clone of github.com/lxyeternal/NPMAnalysis, then ask-jev.js and compare.js as above
node eval/measure-npmanalysis.js path/to/clone eval/sets/npmanalysis.malware.test.txt out.json

# The agent guard, on datasets downloaded from Hugging Face: nemotron, madb0i, madb0i-secrets or rogue
python3 eval/read-guard-sets.py nemotron train.jsonl > examples.jsonl
node eval/measure-guard.js examples.jsonl

# Only the search for passwords and keys: on labeled texts, or on real files, where it counts what is flagged by file type
node eval/measure-secrets.js examples examples.jsonl
node eval/measure-secrets.js packages names.txt
node eval/measure-secrets.js repos repos.txt          # one owner/name per line on GitHub

# Take over new formats from a clone of github.com/gitleaks/gitleaks, then review the diff and run the tests
node eval/make-secret-formats.js path/to/clone > new.js && mv new.js src/guard/secret-formats.js
```

The guard datasets are not copied here. Rogue Security's is for non-commercial use only.

`sets/` holds the package lists. Tune on the `.dev` lists and keep the `.test` lists for the final check. Zip paths start at the dataset's folder.
