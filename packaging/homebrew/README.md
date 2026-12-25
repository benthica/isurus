# Homebrew and Scoop packaging

`isurus.rb` is the Homebrew formula and `../scoop/isurus.json` is the Scoop
manifest. After publishing a release, point both at it:

```bash
gh release download v<version> --repo benthica/isurus --pattern SHA256SUMS
python3 tools/update_packaging.py <version> SHA256SUMS
```

Then copy the files to the repositories users install from:

| File | Destination |
| --- | --- |
| `packaging/homebrew/isurus.rb` | `benthica/homebrew-tap`, `Formula/isurus.rb` |
| `packaging/scoop/isurus.json` | `benthica/scoop-bucket`, `bucket/isurus.json` |

The `Install smoke test` workflow installs from both files. `isurus run` and
`isurus build` need a C compiler; neither package installs one.
