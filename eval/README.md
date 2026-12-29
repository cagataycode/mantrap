# Measuring

These scripts repeat the tests in [the results](../docs/results.md). Malware samples are read in memory and never run.

```sh
node eval/measure-rules.js good names.txt out.json   # one package name per line
node eval/measure-rules.js mal zips.txt out.json     # one path per line to a zip in Datadog's dataset
node eval/ask-jev.js out.json out.jev.json           # needs TYPESAFE_API_KEY set in the shell
node eval/compare.js out.jev.json
node eval/check-guard.js                             # the guard's Jev questions; also needs the key
```

`sets/` holds the package lists. Tune on the `.dev` lists and keep the `.test` lists for the final check. Zip paths start at the dataset's folder.
