# Allowed Sources Check

A GitHub Action that fails a build when a host your app's extension files load from or send requests to is missing
from the `[network_access]` block in `shopify.app.toml`. It reads files on the runner and makes no network request.

Made by SKILLMERC. Not affiliated with or endorsed by Shopify. Shopify is a trademark of Shopify Inc.

## Usage

```yaml
name: network access
on: [push, pull_request]
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: skillmerc/allowed-sources-action@v0.2.0
        with:
          path: extensions
          toml: shopify.app.toml
```

Inputs:

- `path`: the app folder or its extensions folder. Default `.`.
- `toml`: the path to `shopify.app.toml`. Left empty, the tool looks in and above the folder.
- `fail-on-missing`: `"true"` (default) fails the step when anything is missing; `"false"` prints the comparison only.

## What it checks

It runs the Allowed Sources Finder command line (bundled here in `bin/` and `src/`) with `--check`. The log lists
`allowed_sources` and `allowed_navigation_hosts` with the file and line where each host was found, what is missing
from your list, what is already declared, what a wildcard covers, format problems in your list, and your list plus
what is missing, ready to paste.

## What a file scan cannot see

- hosts that third-party scripts load at run time,
- app proxy pages rendered by your server,
- the app home,
- code that is not in the folder.

A passing step does not prove your list is complete. Test on a dev store with Shopify's Network access testing preview.

## Exit codes

- `0`: nothing found in the files is missing from your list.
- `1`: something found is missing (the step fails when `fail-on-missing` is `"true"`).
- `2`: a usage or read error, such as no `shopify.app.toml` found.

## Also

- Run it locally: `npx allowed-sources ./extensions --check` (npm package `allowed-sources`).
- In the browser, with "Check my list": https://skillmerc.com/allowed-sources/?utm_source=github-action&utm_campaign=allowed-sources
- Source and tests: https://github.com/skillmerc/allowed-sources (MIT).

MIT, see `LICENSE`. Made by SKILLMERC.
