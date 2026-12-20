# Contributing to `dlm-network`

> [!IMPORTANT]
> All contributions must stay strictly within **`dlm-network`'s authorized, passive, read-only, forensic, and defensive scope**. PRs introducing offensive or disruptive capabilities (AP cloning / Evil Twin, MITM, deauth/jamming, packet injection, RF replay/cloning, brute-force, exploits, or BadUSB) will be rejected.

## Development Setup

```bash
python3 -m pip install -e ".[dev]"
make install
make test
```

## Rules for Pull Requests

1. **Authorized & defensive scope only** — passive capture, read-only diagnostics, forensic parsing, correlation, reporting, and defensive WIDS alerting.
2. **Release hygiene mandatory** — run `make release-check` and confirm zero personal/scan data, real SSIDs/BSSIDs, secrets, or local `/home/<user>` paths are staged.
3. **UTF-8 hardening** — every `subprocess.run` / `Popen` with `text=True` must set `encoding="utf-8", errors="replace"`.
4. **Living documentation** — update `README.md`, `MANUAL.md`, and `CHANGELOG.md` alongside feature/bugfix PRs.
5. **All tests green** — `python3 -m pytest -v` must pass before merging.
