# auth.py handles API keys and role-based access.
#
# Final-project design (from midterm feedback: "Move secrets into Azure Key Vault using managed
# identity" and "Add role-based access and restrict or remove unrestricted purge"):
#
#   - There are THREE API keys, one per role, stored as Key Vault secrets:
#         api-key-analyst     -> analyst    : read + create/update tickets
#         api-key-automation  -> automation : read + run validation (used ONLY by the Logic App)
#         api-key-admin       -> admin      : everything, including delete and (if enabled) purge
#   - The API reads the secrets with DefaultAzureCredential: the Function App's managed identity in
#     Azure, your `az login` session on your laptop. No key is ever in code or app settings.
#   - Keys are cached for KEY_CACHE_SECONDS (default 300). If a request arrives with a key we don't
#     recognise, we re-read Key Vault (at most once every 30 s) before rejecting it. That is what
#     makes rotation work: put a new secret version in Key Vault and both the API and the Logic App
#     pick it up without a redeploy or a workflow edit.
#   - 401 = no key / wrong key.  403 = valid key, but that role may not do this.

import hmac
import os
import threading
import time
from dataclasses import dataclass

HEADER_NAME = "X-API-Key"

ROLE_SECRETS = {
    "analyst": "api-key-analyst",
    "automation": "api-key-automation",
    "admin": "api-key-admin",
}

# permission -> roles allowed to use it
PERMISSIONS = {
    "read": {"analyst", "automation", "admin"},
    "write": {"analyst", "admin"},
    "delete": {"admin"},
    "validate": {"automation", "admin"},
    "purge": {"admin"},
}


@dataclass(frozen=True)
class Principal:
    role: str

    @property
    def name(self):
        # What gets written to ChangeHistory.Actor. It identifies the KEY (role) that was used,
        # not a named person - see "Known limitations" in the README.
        return f"{self.role}-api-key"


class AuthUnavailable(Exception):
    """Key Vault could not be reached, so we cannot check keys. The API fails closed (503)."""


def _load_from_key_vault():
    from azure.keyvault.secrets import SecretClient

    client = SecretClient(vault_url=os.environ["KEY_VAULT_URI"], credential=_credential())
    return {role: client.get_secret(secret).value for role, secret in ROLE_SECRETS.items()}


_cred = None


def _credential():
    global _cred
    if _cred is None:
        from azure.identity import DefaultAzureCredential
        _cred = DefaultAzureCredential()
    return _cred


def _load_from_environment():
    """Offline fallback for local development ONLY (never used when KEY_VAULT_URI is set)."""
    return {role: os.environ.get(f"LOCAL_API_KEY_{role.upper()}", "") for role in ROLE_SECRETS}


class KeyStore:
    def __init__(self, loader=None, ttl_seconds=None, min_refresh_seconds=30, clock=time.monotonic):
        self._loader = loader
        self._ttl = ttl_seconds if ttl_seconds is not None else int(os.environ.get("KEY_CACHE_SECONDS", "300"))
        self._min_refresh = min_refresh_seconds
        self._clock = clock
        self._keys = None
        self._loaded_at = None
        self._lock = threading.Lock()

    def _pick_loader(self):
        if self._loader:
            return self._loader
        return _load_from_key_vault if os.environ.get("KEY_VAULT_URI") else _load_from_environment

    def _refresh(self):
        try:
            keys = self._pick_loader()()
        except Exception as exc:
            raise AuthUnavailable("Could not read API keys from Key Vault") from exc
        self._keys = {role: value for role, value in keys.items() if value}
        self._loaded_at = self._clock()

    def _age(self):
        return float("inf") if self._loaded_at is None else self._clock() - self._loaded_at

    @staticmethod
    def _match(keys, provided):
        # hmac.compare_digest takes the same time no matter where two values differ, which reduces
        # the timing information an attacker could use to work out the key one character at a time.
        # We compare against every role key (no early exit) for the same reason.
        found = None
        for role, expected in keys.items():
            if hmac.compare_digest(provided.encode(), expected.encode()):
                found = role
        return found

    def identify(self, provided):
        """Return the role that owns this key, or None."""
        if not provided:
            return None
        with self._lock:
            if self._keys is None or self._age() > self._ttl:
                self._refresh()
            role = self._match(self._keys, provided)
            # Unknown key: maybe it was just rotated. Re-read Key Vault, but rate-limit it so
            # random bad keys can't hammer the vault.
            if role is None and self._age() > self._min_refresh:
                self._refresh()
                role = self._match(self._keys, provided)
            return role


key_store = KeyStore()


def authenticate(req):
    """Returns (principal, None) or (None, reason) where reason is 'missing' or 'invalid'."""
    provided = (req.headers.get(HEADER_NAME) or "").strip()
    if not provided:
        return None, "missing"
    role = key_store.identify(provided)
    if role is None:
        return None, "invalid"
    return Principal(role), None


def is_allowed(principal, permission):
    return principal.role in PERMISSIONS[permission]