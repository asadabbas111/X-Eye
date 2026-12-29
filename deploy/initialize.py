"""Create a new installation's private vault key, then initialize its account."""
from __future__ import annotations

import os
import secrets
import subprocess
import sys
from pathlib import Path


def main() -> None:
    home = Path(os.environ['XEYE_LOCAL_HOME']).resolve()
    home.mkdir(parents=True, exist_ok=True)
    key = Path(os.environ.get('XEYE_VAULT_KEY_FILE', str(home / 'vault-key')))
    key.parent.mkdir(parents=True, exist_ok=True)
    try:
        descriptor = os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(descriptor, 'w', encoding='ascii') as stream:
            stream.write(secrets.token_hex(32))
    subprocess.run([sys.executable, '-B', '-m', 'deploy.bootstrap_local'], check=True)
    print('Initialized. Keep access.json and the vault key private.')


if __name__ == '__main__':
    main()
