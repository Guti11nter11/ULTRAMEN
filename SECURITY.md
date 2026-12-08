# Security policy

## Reporting a vulnerability in ULTRAMEN

Please **do not open a public issue**. Use GitHub's private vulnerability reporting:
**Security → Report a vulnerability** on this repository.

Include a description, affected version, and a minimal reproduction. You can expect
an acknowledgement within 72 hours and a fix or mitigation plan within 14 days for
confirmed issues. Reporters are credited in the release notes unless they prefer
otherwise.

## Scope

In scope:

- Code execution, path traversal or file disclosure triggered by scanning a crafted
  repository (ULTRAMEN must treat every scanned file as hostile data).
- Secrets printed unredacted in any output format.
- The GitHub Action allowing injection through its inputs.

Detection gaps (a malicious package ULTRAMEN does not flag) are welcome as regular
issues using the **New detection rule** template, as long as they contain no live
malware. Describe the pattern or use a defanged sample.

## Supported versions

Only the latest release receives security fixes.
