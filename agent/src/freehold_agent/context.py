"""Client for the user's context store.

The store (``context-store/src/server.ts``) is a zero-knowledge blob server:
it lists, returns and accepts entries keyed per user, each an opaque
``encrypted_data`` string, and knows nothing of what is inside. Everything
this client offers beyond that, reading entries as data, scoping them,
searching and ranking them, happens here after decryption, so the store's
API surface never has to grow and plaintext never leaves this process.

Reading needs the vault's keys. The user's apps create the vault under a
password the user types and never send to the store, so the agent holds no
key until it is told the password: :meth:`ContextClient.unlock` takes the
user id and password, opens the vault's header with them, and keeps the keys
derived from it in memory until :meth:`lock` or :meth:`disconnect`. The
password is not kept.

Scopes are paths such as ``personal/age``, and a scope is also a storage
key: the data a rule governs is stored under the rule's scope, and
:meth:`ContextClient.entry` reads that one key. :meth:`ContextClient.entries`
lists a scope and what is under ``scope/`` (``personal/age/history``), never
what is beside it (``personal/name``) or merely prefixed by it
(``personality``); it serves listings such as the end-user's policies, not a
read that leaves the agent, because an entry under a scope has its own
scope and its own rule. Every listing names a scope: with none, or an
empty one, nothing is listed.

Search is lexical: each top-level field of each entry in scope is one item,
ranked by the share of the query's terms found in the field's name or
value. An empty query lists the scope. Semantic ranking is a later step.

An entry the held key does not open (written under another vault key, or
not in the vault format) is skipped with a warning by a listing, since the
password was checked at unlock and one stray entry should not block a
listing; a one-key read raises instead, since that entry is the whole read.
A read that fails to reach the store raises on either path.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import ssl
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote, unquote

import httpx2

from freehold_agent.config import ContextConfig
from freehold_agent.errors import ContextKeyInvalid, ContextLocked, ContextUnavailable
from freehold_agent.scope import in_scope, is_key
from freehold_agent.vault import (
    HEADER_KEY,
    VaultFormatError,
    VaultKeyError,
    decrypt_entry,
    derive_audit_key,
    derive_entry_key,
    open_header,
)

logger = logging.getLogger(__name__)

# A run of letters and digits in any script; _terms then splits each run at
# camelCase and letter/digit boundaries, so "birthDate" yields birth, date.
_WORD = re.compile(r"[^\W_]+")

# Entries in a scope are fetched together, this many at a time, so a broad
# scope cannot flood the store.
READ_CONCURRENCY = 4

# Pause before an unlock attempt that follows a failed one: ~0.5 s doubling
# to 8 s, so the endpoint is a poor password oracle and the password
# derivation's work stays bounded. Attempts are serialised, so a flood waits rather than piling up.
UNLOCK_BACKOFF_BASE_SECONDS = 0.5
UNLOCK_BACKOFF_MAX_SECONDS = 8.0


@dataclass
class ContextEntry:
    """A stored entry, decrypted.

    ``data`` is the entry's JSON value, usually an object; an entry whose
    plaintext is not JSON is carried as that string.
    """

    key: str
    data: object
    version: int
    updated_at: str

    def fields(self) -> list[tuple[str, object]]:
        """The entry's top-level fields; a non-object entry is one field, ``value``."""
        if isinstance(self.data, dict):
            return [(str(name), value) for name, value in self.data.items()]
        return [("value", self.data)]


class ContextReader(Protocol):
    """Reads entries from the context store, decrypted."""

    async def entries(self, scope: str | None = None) -> list[ContextEntry]:
        """Return the entries in scope, or raise ContextUnavailable naming why not."""
        ...

    async def entry(self, key: str) -> ContextEntry | None:
        """The entry under ``key``, None if there is none; raises if unreadable or unopenable."""
        ...


@dataclass(frozen=True)
class _RawEntry:
    """An entry as the store returns it: still encrypted."""

    key: str
    encrypted_data: str
    version: int
    updated_at: str


@dataclass
class ContextItem:
    """One field of one entry, as a search result.

    ``id`` is ``<entry key>/<field>`` with the field percent-encoded, so a
    key may contain slashes and the last one always separates the two;
    ``content`` is the field's value, as the string it is or as JSON when it
    is not a string.
    """

    id: str
    content: str
    score: float
    metadata: dict[str, object] | None = None


def _terms(text: str) -> list[str]:
    """Lower-cased search terms of ``text``; see _WORD for what counts as one."""
    terms: list[str] = []
    for word in _WORD.findall(text):
        start = 0
        for i in range(1, len(word)):
            prev, cur = word[i - 1], word[i]
            after = word[i + 1] if i + 1 < len(word) else ""
            camel = cur.isupper() and (prev.islower() or (prev.isupper() and after.islower()))
            if camel or cur.isdigit() != prev.isdigit():
                terms.append(word[start:i].lower())
                start = i
        terms.append(word[start:].lower())
    return terms


def _score(terms: list[str], text: str) -> float:
    """Share of the query terms present in ``text``; 1.0 for an empty query."""
    if not terms:
        return 1.0
    words = set(_terms(text))
    return sum(term in words for term in terms) / len(terms)


def _content(value: object) -> str:
    """A field's value as text: the string it is, or JSON with its non-ASCII text kept."""
    return value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)


class ContextClient:
    """Reads a user's entries from the context store, decrypting them here.

    The HTTP client is opened on first use (or :meth:`connect`) and closed by
    :meth:`disconnect`, unless one is injected, in which case its owner closes
    it. Every read needs :meth:`unlock` first; otherwise :class:`ContextLocked`
    is raised. Every failure to read is a :class:`ContextUnavailable` whose
    message names the cause, so a caller can report it without inspecting it.
    """

    def __init__(
        self,
        config: ContextConfig,
        *,
        client: httpx2.AsyncClient | None = None,
        verify: ssl.SSLContext | bool = True,
    ) -> None:
        """Set up a client for the store ``config`` names; no connection is made yet.

        Args:
            config: Where the store listens and how long a read may take.
            client: An HTTP client to use instead of opening one; its owner
                closes it.
            verify: What an opened client verifies the store against; ignored
                when ``client`` is given.
        """
        self.config = config
        self._owns_client = client is None
        self._client = client
        self._verify = verify
        self._user_id: str | None = None
        self._entry_key: bytes | None = None
        self._audit_key: bytes | None = None
        self._unlock_gate = asyncio.Lock()
        self._failed_unlocks = 0
        self._locks = 0  # counts lock() calls, so an unlock can tell one arrived mid-check.
        self._session = 0  # advances on every lock and successful unlock.
        self._read_slots = asyncio.Semaphore(READ_CONCURRENCY)

    async def connect(self) -> None:
        """Open the HTTP connection pool. Reads open it on demand, so this is optional."""
        self._http()

    async def disconnect(self) -> None:
        """Forget the vault keys and close the connection pool this client opened.

        An injected client is detached, not closed; its owner closes it. Any
        pool opened after that is this client's own.
        """
        self.lock()
        client, self._client = self._client, None
        if client is not None and self._owns_client:
            await client.aclose()
        self._owns_client = True

    async def unlock(self, user_id: str, password: str) -> None:
        """Hold the vault keys for ``user_id``, after opening the vault's header.

        Attempts are serialised, and one that follows a failure waits first
        (see UNLOCK_BACKOFF_BASE_SECONDS). A failed attempt, or a lock() that
        arrives during the check, leaves whatever keys were held as they were.

        Raises:
            ContextKeyInvalid: The password does not open the vault.
            ContextLocked: lock() was called while the password was being checked.
            ContextUnavailable: The store cannot be reached or answers
                unexpectedly, or holds no readable vault for the user.
        """
        async with self._unlock_gate:
            if self._failed_unlocks:
                await asyncio.sleep(self._unlock_backoff())
            locks_before = self._locks
            try:
                vault_key = await self._vault_key(user_id, password)
            except ContextKeyInvalid:
                self._failed_unlocks += 1
                raise
            if self._locks != locks_before:
                raise ContextLocked("locked while the password was being checked")
            self._failed_unlocks = 0
            self._user_id = user_id
            self._entry_key = derive_entry_key(vault_key)
            self._audit_key = derive_audit_key(vault_key)
            self._session += 1

    @property
    def session(self) -> int:
        """Which vault session this is; a different number means a lock or unlock happened."""
        return self._session

    @property
    def user_id(self) -> str | None:
        """Whose vault the held secret opens, or None while locked."""
        return self._user_id

    def _unlock_backoff(self) -> float:
        doublings = min(self._failed_unlocks - 1, 16)  # already past the cap by then.
        return min(UNLOCK_BACKOFF_BASE_SECONDS * 2**doublings, UNLOCK_BACKOFF_MAX_SECONDS)

    async def _vault_key(self, user_id: str, password: str) -> bytes:
        """The vault key of ``user_id``, from the stored header and ``password``."""
        raw = await self._raw_entry(user_id, HEADER_KEY)
        if raw is None:
            raise ContextUnavailable("the context store holds no vault for this user")
        try:
            # Off the event loop: the password derivation is deliberately slow.
            return await asyncio.to_thread(open_header, raw.encrypted_data, password)
        except VaultFormatError as exc:
            raise ContextUnavailable(f"the vault header cannot be read: {exc}") from exc
        except VaultKeyError as exc:
            raise ContextKeyInvalid("the password does not open the vault") from exc

    def lock(self) -> None:
        """Forget the vault keys; reads raise ContextLocked until the next unlock.

        A read already in progress completes with the key it took; lock
        is a boundary for new reads, not a cancellation of running ones. An
        unlock whose check is in progress is discarded.
        """
        self._locks += 1
        self._session += 1
        self._user_id = self._entry_key = self._audit_key = None

    @property
    def is_unlocked(self) -> bool:
        """Whether the vault keys are held."""
        return self._entry_key is not None

    async def entries(self, scope: str | None = None) -> list[ContextEntry]:
        """The user's entries in ``scope``, decrypted, by key; none without a scope.

        Entries are fetched and decrypted concurrently, READ_CONCURRENCY at a
        time. One deleted between the listing and its read, or one the held
        key does not open, is left out (the latter with a warning).

        Raises:
            ContextLocked: No vault key is held.
            ContextUnavailable: The store cannot be reached or answers unexpectedly.
        """
        user_id, entry_key = self._secret()
        if not scope or not scope.strip("/"):
            return []  # no scope at all; nothing is listed
        if not is_key(scope):
            raise ValueError(f"not a clean path: {scope!r}")
        keys = sorted(k for k in await self._keys(user_id) if in_scope(k, scope))
        read = await asyncio.gather(
            *(self._read(user_id, key, entry_key, skip_unopenable=True) for key in keys)
        )
        return [entry for entry in read if entry is not None]

    async def entry(self, key: str) -> ContextEntry | None:
        """The one entry stored under ``key``, decrypted, or None if there is none.

        ``key`` must be a clean path (no leading, trailing or doubled slash);
        anything else is a ValueError, never a read of an odd key. An entry
        the held key does not open raises ContextKeyInvalid: it is the
        whole read, so there is nothing to fall back on. Raises as
        :meth:`entries` does otherwise.
        """
        if not is_key(key):
            raise ValueError(f"not a clean path: {key!r}")
        user_id, entry_key = self._secret()
        return await self._read(user_id, key, entry_key, skip_unopenable=False)

    async def _read(
        self, user_id: str, key: str, entry_key: bytes, *, skip_unopenable: bool
    ) -> ContextEntry | None:
        """One key's entry, or None if absent; an entry that will not open is skipped or raised."""
        async with self._read_slots:
            raw = await self._raw_entry(user_id, key)
            if raw is None:
                return None
            try:
                return self._open(raw, entry_key)
            except ContextKeyInvalid as exc:
                if not skip_unopenable:
                    raise
                logger.warning("skipping entry %r: %s", key, exc)
                return None

    async def search(
        self,
        query: str,
        scope: str | None = None,
        limit: int = 10,
    ) -> list[ContextItem]:
        """Fields of the entries in ``scope`` that match ``query``, best first.

        An empty query returns every field in scope; otherwise only fields
        with at least one query term, ranked by the share of terms matched.
        Ties keep entry-key then field order. Raises as :meth:`entries` does.
        """
        terms = _terms(query)
        items: list[ContextItem] = []
        for entry in await self.entries(scope):
            for field, value in entry.fields():
                content = _content(value)
                score = _score(terms, f"{field} {content}")
                if score > 0:
                    items.append(self._item(entry, field, content, score))
        items.sort(key=lambda item: -item.score)
        return items[:limit]

    async def get(self, item_id: str) -> ContextItem | None:
        """The item ``<entry key>/<field>``, or None if either is missing.

        Raises as :meth:`entries` does.
        """
        key, sep, field = item_id.rpartition("/")
        if not sep:
            return None
        field = unquote(field)
        user_id, entry_key = self._secret()
        entry = await self._read(user_id, key, entry_key, skip_unopenable=False)
        if entry is None:
            return None
        for name, value in entry.fields():
            if name == field:
                return self._item(entry, field, _content(value), 1.0)
        return None

    @staticmethod
    def _item(entry: ContextEntry, field: str, content: str, score: float) -> ContextItem:
        return ContextItem(
            id=f"{entry.key}/{quote(field, safe='')}",
            content=content,
            score=score,
            metadata={
                "key": entry.key,
                "field": field,
                "version": entry.version,
                "updated_at": entry.updated_at,
            },
        )

    def _secret(self) -> tuple[str, bytes]:
        if self._user_id is None or self._entry_key is None:
            raise ContextLocked("context store locked")
        return self._user_id, self._entry_key

    async def audit_key(self) -> bytes | None:
        """The key the audit record's request commitments derive from, or None while locked.

        It is derived from the vault key, so only the end-user can verify a
        commitment, and a copy of the log is no cheaper a way to test a
        password than the vault is.
        """
        return self._audit_key

    def _http(self) -> httpx2.AsyncClient:
        if self._client is None:
            self._client = httpx2.AsyncClient(
                base_url=self.config.endpoint,
                timeout=self.config.timeout_seconds,
                verify=self._verify,
            )
        return self._client

    async def _request(self, path: str, user_id: str) -> httpx2.Response:
        """GET ``path`` as ``user_id``; a transport failure is ContextUnavailable."""
        try:
            return await self._http().get(path, headers={"X-User-ID": user_id})
        except httpx2.HTTPError as exc:
            raise ContextUnavailable("context store unreachable") from exc

    async def _keys(self, user_id: str) -> list[str]:
        """Every entry key the store holds for ``user_id``.

        Raises:
            ContextUnavailable: The store cannot be reached, answers with an
                error status, or returns something other than a key listing.
        """
        response = await self._request("/entries", user_id)
        if response.status_code != 200:
            raise ContextUnavailable(f"context store error: HTTP {response.status_code}")
        payload = _json(response)
        keys = payload.get("keys") if isinstance(payload, dict) else None
        if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
            raise ContextUnavailable("context store returned an unexpected listing")
        return keys

    async def _raw_entry(self, user_id: str, key: str) -> _RawEntry | None:
        """One entry as stored, still encrypted, or None if the store has no such key.

        Raises:
            ContextUnavailable: The store cannot be reached, answers with an
                error status other than 404, or returns a malformed entry.
        """
        response = await self._request(f"/entries/{quote(key, safe='')}", user_id)
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise ContextUnavailable(f"context store error: HTTP {response.status_code}")
        payload = _json(response)
        if not isinstance(payload, dict):
            raise ContextUnavailable(f"context store returned an unexpected entry for {key!r}")
        encrypted_data = payload.get("encrypted_data")
        version = payload.get("version")
        updated_at = payload.get("updated_at")
        if (
            not isinstance(encrypted_data, str)
            or not isinstance(version, int)
            or not isinstance(updated_at, str)
        ):
            raise ContextUnavailable(f"context store returned an unexpected entry for {key!r}")
        return _RawEntry(key, encrypted_data, version, updated_at)

    @staticmethod
    def _open(raw: _RawEntry, entry_key: bytes) -> ContextEntry:
        """Decrypt a raw entry; one that will not open is ContextKeyInvalid."""
        try:
            plaintext = decrypt_entry(raw.encrypted_data, entry_key, raw.key)
        except (VaultFormatError, VaultKeyError) as exc:
            raise ContextKeyInvalid(f"cannot open entry {raw.key!r}: {exc}") from exc
        try:
            data: object = json.loads(plaintext)
        except ValueError:
            data = plaintext
        return ContextEntry(key=raw.key, data=data, version=raw.version, updated_at=raw.updated_at)


def _json(response: httpx2.Response) -> object:
    """The response body as JSON; anything else is ContextUnavailable."""
    try:
        return response.json()
    except ValueError as exc:
        raise ContextUnavailable("context store returned a non-JSON response") from exc
