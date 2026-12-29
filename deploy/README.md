# Deployment helpers

Start with the root `INSTALL_GUIDE.txt` and `README.md`. The Windows launcher
keeps state in `.xeye-local/` by default. Compose keeps it in `xeye_data`.
Both initialize a unique local account and encryption key for the operator.

`initialize.py` prepares the private key for a fresh container installation.
`bootstrap_local.py` initializes the account, database and public index.
The default release disables seeded cases. The synthetic fixture generator
and tests remain available for explicit validation.

The lower-level backup, restore, migration and load tools are engineering
utilities. Read their `--help` and source before using them. Never run a load
test against a real evidence store. Back up the vault key with the databases.
