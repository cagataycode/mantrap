`run.js` measures the fixed rules. It reads malware samples in memory and never runs them.

    node eval/run.js good names.txt out.json     # one package name per line
    node eval/run.js mal  zips.txt  out.json     # one path per line to a zip in Datadog's dataset

The lists used for the README's figures are in `sets/`. Zip paths there start at the dataset's folder.

Then ask Jev, and compare. This needs a key.

    node eval/jev.js out.json out.jev.json
    node eval/combine.mjs out.jev.json
    node eval/guard.js
