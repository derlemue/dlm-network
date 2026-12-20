## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New passive / defensive / forensic feature
- [ ] Parser / hardware sensor enhancement
- [ ] Documentation / reporting / release hygiene
- [ ] Refactor / performance improvement

## Mandatory Checklist

- [ ] **Authorized & defensive scope only** — no offensive/disruptive modules (no AP cloning / Evil Twin, MITM, deauth/jamming, packet injection, RF replay/cloning, brute-force, or BadUSB).
- [ ] **Hygiene verified** — `python3 scripts/check_release_hygiene.py --allow-home-paths` passes with zero leaks (no real SSIDs/BSSIDs, PCAPs, `data/`, `reports/`, `config/target.yaml`, or secrets).
- [ ] **UTF-8 hardening** — every `subprocess.run` / `Popen` using `text=True` specifies `encoding="utf-8", errors="replace"`.
- [ ] **Tests passing** — `python3 -m pytest -v` passes.
- [ ] **Living docs updated** — `README.md`, `MANUAL.md`, and `CHANGELOG.md` updated where applicable.
