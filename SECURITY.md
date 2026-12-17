# Reporting a vulnerability

Please report sandbox escapes, host data exposure and failures to enforce
policy privately. Use **Report a vulnerability** on the
[Security tab](https://github.com/abdallahraw/zts/security) if available.
If private reporting is unavailable, open an issue asking for a private
contact channel. Keep exploit details out of the public issue.

Include the following in the private report.

- The zts version or commit and your OS version.
- The kernel and bubblewrap versions, or the Sandboxie-Plus version.
- The relevant profile settings and a minimal, harmless reproducer.
- What you expected to be blocked and what reached the host.
- Whether the result was a host change, a private box copy or a missing alert.

Remove credentials, personal paths and identifying details from logs.
Avoid sending executables or entire sandbox stores.

The [threat model](README.md#threat-model) lists known coverage gaps.
