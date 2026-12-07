# Security policy

Please report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on
[commandctrl/adf-honeypot](https://github.com/commandctrl/adf-honeypot/security/advisories/new). Don't open a public issue for them.

Include the version or commit, what you did, what happened, and what you expected. We aim to acknowledge reports
within a week. Supported versions: the latest release on `main`.

Scope notes:
- The decoy must never execute, fetch or resolve visitor input, never contact third parties, and always send its
  honeypot notice. Any way to break one of those properties is in scope and high priority.
- Being able to tell that it is a honeypot is not a vulnerability: it says so on every response.
