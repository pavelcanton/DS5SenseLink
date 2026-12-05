## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix (non-breaking change)
- [ ] New feature / enhancement
- [ ] Game profile / Mod catalog update
- [ ] Documentation / UI localization (RU / EN)
- [ ] Security / Architecture refactor

## Verification Checklist

- [ ] `py -m pytest -q --cov-branch --cov-fail-under=95` passes locally
- [ ] `py -m ruff check src tests run.py scripts dualsense_bridge.spec` reports `0` errors
- [ ] `py -m mypy --strict --explicit-package-bases src tests run.py scripts` reports `0` errors
- [ ] `node --check` passes for all `src/dualsense_bridge/web/static/*.js` modules
- [ ] MIT license hygiene preserved (zero GPL/AGPL/non-commercial code copied)
- [ ] Safety invariants preserved (Trigger Opcode Firewall `0xFC–0xFE`, zero NVS/flash writes, zero `WH_KEYBOARD_LL`/`SendInput`, strict CSP, Zero-PII)
- [ ] Docs / screenshots updated if user-facing behavior changed
