# Contributing to `dlm-network`

## Development Setup

```bash
python3 -m pip install -e ".[dev]"
make install
make test
```

## Rules for Pull Requests

1. **Authorized & defensive scope only** — no exploits, brute-force modules, deauth, jamming, or injection.
2. **Release hygiene mandatory** — run `make release-check` and confirm zero personal/scan data, real SSIDs/BSSIDs, or local paths are staged.
3. **UTF-8 hardening** — every `subprocess.run`/`Popen` with `text=True` must set `encoding="utf-8", errors="replace"`.
4. **Living documentation** — update `MANUAL.md` and `CHANGELOG.md` alongside feature/bugfix PRs.
5. **All tests green** — `python3 -m pytest -v` must pass before merging.
