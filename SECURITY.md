# Security and case privacy

Use this workbench only on files you are authorized to examine. Keep it bound
to loopback. An uploaded case can contain private material and should stay in
the operator's protected runtime workspace, outside source control.

The first run generates a unique account and a vault encryption key. Never
publish `access.json`, the vault key, sessions, backups, case databases or
evidence exports. A backup needs both the database and the corresponding key.
Protect backups using workstation access controls and appropriate encryption.

This repository contains synthetic test credentials only. They do not log in
to a new installation. The application generates the installation credentials.

The publication check detects known forbidden file categories, common secret
formats and workstation identity markers. It is a review aid, not a guarantee
that arbitrary future content is nonconfidential. Run an independent secret
scanner and inspect the Git diff before making updates public.

If a real credential is accidentally shared, revoke or rotate it first.
Removing it from the current file does not remove previous Git commits or
copies. Follow [GitHub's sensitive-data removal guide](https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository).

Do not put private evidence or a working password in a public issue. Describe
the failing component using a minimal synthetic example and redacted logs.
