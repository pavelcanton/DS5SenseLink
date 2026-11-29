---
name: Bug report
about: Report a bug, protocol/audio/telemetry issue, or hardware test finding
title: "[Bug]: "
labels: ["bug"]
assignees: []
---

## Summary
A concise description of the bug or unexpected behavior.

## Environment
- **DualSense Bridge version:** (e.g., `v0.5.0` or commit hash)
- **Windows version & build:** (e.g., Windows 10 22H2 Build 19045 / Windows 11 24H2 Build 26100)
- **Python version:** (e.g., `3.13.x`)
- **Controller model / revision:** (e.g., `BDM-060` / `CFI-ZCT2W`, `BDM-050` / `CFI-ZCT1W`, `DualSense Edge` / `CFI-ZCP1`, or `Mock Mode`)
- **Connection method:** (USB-C / `Raspberry Pi Pico 2 W` + `DS5Dongle v0.8.0` / Bluetooth adapter model)

## Steps to Reproduce
1. Run `...`
2. Open / send `...`
3. Observe `...`

## Expected Behavior
What should have happened instead.

## Actual Behavior & Diagnostics
Paste relevant terminal logs or sanitized output of `py run.py doctor --json` / `DualSenseBridge.exe doctor --json` (please remove any personal file paths, usernames, controller MAC addresses, serial numbers, and API keys before posting).

```text
```

## Additional Context
Screenshots, game title / `.exe`, HID report hex, or telemetry packet details if applicable.
