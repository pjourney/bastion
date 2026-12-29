---
name: Bug report
about: Something in bastion did not work as expected
title: ""
labels: bug
---

## What happened

What did you see? Quote the status line, the job error, or the command output.

## What you expected

## Steps to reproduce

1.
2.
3.

A synthetic target (`example.com`, a file under `/tmp`) is ideal. Leave real investigation data out.

## Environment

`bastion doctor` output, with home-directory paths trimmed if you prefer:

```text

```

- bastion version (`bastion --version`):
- OS:
- Terminal and size (minimum 80×24; Inspector becomes a drawer below 110 columns):
- Install method: `cargo install --path .` / `cargo install --git` / other
- Agent CLI, if the bug involves Ask (`claude`, `codex`, or a custom profile):

## Logs

Logs are daily files under the data directory. `bastion config` prints the log directory (`~/.local/share/bastion/logs` on Linux).

Paste the relevant lines, or attach the file. Redact tokens, cookies, and personal data first. Pass `--debug` and retry once if the default log does not show the failure.

## Checklist

- [ ] I searched existing issues for the same failure
- [ ] This is a defect in bastion, not a question about a third-party OSINT result
