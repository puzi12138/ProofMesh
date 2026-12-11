"""Read-only proof snapshots, hardened sync state machine, and PG-backed idempotent outbox."""

from __future__ import annotations

import copy
import hashlib
import json
import random
import re
import subprocess
import time
import uuid
from dataclasses import dataclass
from enum import Enum
from urllib.error import HTTPError, URLError

from . import goldbach_policy
from .goldbach_contract import KPROOF_MAGIC, MAX_KPROOF_BYTES
from .goldbach_runtime import CATALOGUE_PAUSE_TAG, GITHUB_LOGIN
from .goldbach_runtime import GOLDBACH_GAP_ID as GAP
from .local_config import StaleSetting

GATEWAY_STATES = {
    "claiming",
    "claimed",
    "submitting",
    "submitted",
    "checking",
    "kernel_verified",
    "accepted",
    "rejected",
    "expired",
    "released",
    "error",
    "blocked",
}

OUTBOX_SETTING_NAME = "goldbach_outbox"
SYNC_STATE_SETTING_NAME = "goldbach_sync_state"
OUTBOX_NAMESPACE = uuid.UUID("7f3b8c9e-6c28-4d89-9f7e-2e5b3f8d1a4c")
OUTBOX_ACTIONS = frozenset({"claim", "submit", "report_progress", "release"})
MAX_OUTBOX_HISTORY = 16
DEFAULT_MAX_TERMINAL_ENTRIES = 500
DEFAULT_MAX_ATTEMPTS = 5
DEFAULT_BASE_BACKOFF_SECONDS = 2.0
DEFAULT_MAX_BACKOFF_SECONDS = 300.0
DEFAULT_JITTER_RATIO = 0.25

_HTTP_STATUS_RE = re.compile(r"\bHTTP\s+([1-5][0-9]{2})\b")
_PRIORITY_HIGH_THRESHOLD = 50


class OutboxState(str, Enum):
    """Explicit lifecycle states for external Goldbach mutation intents."""

    PENDING = "PENDING"
    DISPATCHING = "DISPATCHING"
    REMOTE_ACCEPTED = "REMOTE_ACCEPTED"
    RECONCILED = "RECONCILED"
    FAILED_RETRYABLE = "FAILED_RETRYABLE"
    FAILED_TERMINAL = "FAILED_TERMINAL"


OUTBOX_TERMINAL_STATES = frozenset({
    OutboxState.RECONCILED,
    OutboxState.FAILED_TERMINAL,
})

OUTBOX_TRANSITIONS: dict[OutboxState, frozenset[OutboxState]] = {
    OutboxState.PENDING: frozenset({
        OutboxState.DISPATCHING,
        OutboxState.FAILED_RETRYABLE,
        OutboxState.FAILED_TERMINAL,
    }),
    OutboxState.DISPATCHING: frozenset({
        OutboxState.REMOTE_ACCEPTED,
        OutboxState.FAILED_RETRYABLE,
        OutboxState.FAILED_TERMINAL,
    }),
    OutboxState.REMOTE_ACCEPTED: frozenset({
        OutboxState.RECONCILED,
        OutboxState.FAILED_TERMINAL,
    }),
    OutboxState.FAILED_RETRYABLE: frozenset({
        OutboxState.DISPATCHING,
        OutboxState.REMOTE_ACCEPTED,
        OutboxState.FAILED_TERMINAL,
    }),
    OutboxState.RECONCILED: frozenset(),
    OutboxState.FAILED_TERMINAL: frozenset(),
}

GATEWAY_JOB_TRANSITIONS: dict[str | None, frozenset[str]] = {
    None: frozenset({"claiming"}),
    "claiming": frozenset({"claiming", "claimed", "blocked", "error"}),
    "claimed": frozenset({"claimed", "submitting", "expired", "released", "blocked", "error"}),
    "submitting": frozenset({
        "submitting",
        "submitted",
        "checking",
        "kernel_verified",
        "accepted",
        "rejected",
        "expired",
        "released",
        "blocked",
        "error",
    }),
    "submitted": frozenset({
        "submitted",
        "checking",
        "kernel_verified",
        "accepted",
        "rejected",
        "expired",
        "released",
        "blocked",
        "error",
    }),
    "checking": frozenset({
        "checking",
        "kernel_verified",
        "accepted",
        "rejected",
        "expired",
        "released",
        "blocked",
        "error",
    }),
    "kernel_verified": frozenset({
        "kernel_verified",
        "accepted",
        "rejected",
        "expired",
        "released",
        "blocked",
        "error",
    }),
    "rejected": frozenset({"rejected", "submitting", "expired", "released", "blocked", "error"}),
    "expired": frozenset({"expired", "claiming"}),
    "blocked": frozenset({
        "blocked",
        "claiming",
        "claimed",
        "submitting",
        "submitted",
        "checking",
        "kernel_verified",
        "rejected",
    }),
    "accepted": frozenset({"accepted"}),
    "released": frozenset({"released"}),
    "error": frozenset({"error"}),
}


class ErrorClass(str, Enum):
    """Error retryability classification for external Goldbach operations."""

    RETRYABLE = "retryable"
    TERMINAL = "terminal"


class IllegalStateTransition(ValueError):
    """Raised when a sync/outbox or gateway job attempts an illegal state jump."""

    def __init__(self, current, target, *, entity="outbox"):
        self.current = current
        self.target = target
        self.entity = entity
        super().__init__(f"illegal {entity} state transition: {current!r} -> {target!r}")


def _coerce_outbox_state(value: str | OutboxState) -> OutboxState:
    if isinstance(value, OutboxState):
        return value
    if isinstance(value, str):
        try:
            return OutboxState(value)
        except ValueError:
            pass
    raise IllegalStateTransition(value, value, entity="outbox")


def validate_outbox_transition(current: str | OutboxState, target: str | OutboxState) -> OutboxState:
    """Validate and return ``target`` if ``current -> target`` is legal."""
    src = _coerce_outbox_state(current)
    try:
        dst = _coerce_outbox_state(target)
    except IllegalStateTransition:
        raise IllegalStateTransition(src.value, target, entity="outbox") from None
    if dst not in OUTBOX_TRANSITIONS[src]:
        raise IllegalStateTransition(src.value, dst.value, entity="outbox")
    return dst


def validate_gateway_transition(current: str | None, target: str) -> str:
    """Validate a gateway job lifecycle state transition."""
    if not isinstance(target, str) or target not in GATEWAY_STATES:
        raise IllegalStateTransition(current, target, entity="gateway_job")
    if current is not None and (not isinstance(current, str) or current not in GATEWAY_JOB_TRANSITIONS):
        raise IllegalStateTransition(current, target, entity="gateway_job")
    if target not in GATEWAY_JOB_TRANSITIONS[current]:
        raise IllegalStateTransition(current, target, entity="gateway_job")
    return target


def make_idempotency_key(
    action: str,
    task_id: str,
    *,
    artifact_sha256: str = "",
    submission_uuid: str = "",
    attempt_scope: str = "",
) -> str:
    """Build a deterministic idempotency key from ``(action, task_id, discriminator)``."""
    if action not in OUTBOX_ACTIONS:
        raise ValueError(f"unsupported Goldbach outbox action: {action!r}")
    if not isinstance(task_id, str) or not task_id.strip() or len(task_id) > 200:
        raise ValueError(f"invalid Goldbach task_id: {task_id!r}")
    for field_name, field_value in (
        ("artifact_sha256", artifact_sha256),
        ("submission_uuid", submission_uuid),
        ("attempt_scope", attempt_scope),
    ):
        if not isinstance(field_value, str):
            raise TypeError(f"{field_name} must be a string")
    discriminator = artifact_sha256.strip() or submission_uuid.strip() or attempt_scope.strip() or "default"
    canonical = json.dumps([action, task_id, discriminator], separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]
    return f"{action}:{task_id}:{digest}"


def deterministic_submission_uuid(idempotency_key: str) -> str:
    """Derive a stable UUIDv5 submission identifier from an idempotency key."""
    if not isinstance(idempotency_key, str) or not idempotency_key:
        raise ValueError("idempotency_key must be a non-empty string")
    return str(uuid.uuid5(OUTBOX_NAMESPACE, idempotency_key))


def classify_external_error(
    exc_or_message: BaseException | str,
    *,
    status_code: int | None = None,
) -> tuple[ErrorClass, str]:
    """Classify an external Goldbach error as retryable or terminal."""
    code = status_code
    message = str(exc_or_message)
    if isinstance(exc_or_message, HTTPError):
        if code is None:
            code = exc_or_message.code
        message = f"HTTP {exc_or_message.code}: {exc_or_message.reason or ''}".strip(": ")
    elif isinstance(exc_or_message, (TimeoutError, subprocess.TimeoutExpired, ConnectionError)):
        return ErrorClass.RETRYABLE, (message or type(exc_or_message).__name__)[:512]
    elif isinstance(exc_or_message, URLError):
        return ErrorClass.RETRYABLE, (message or "network unavailable")[:512]
    elif isinstance(exc_or_message, OSError):
        return ErrorClass.RETRYABLE, (message or type(exc_or_message).__name__)[:512]

    if code is None:
        matched = _HTTP_STATUS_RE.search(message)
        if matched:
            code = int(matched.group(1))

    if code is not None:
        if code in {408, 429} or 500 <= code <= 599:
            return ErrorClass.RETRYABLE, message[:512]
        if 400 <= code <= 499:
            return ErrorClass.TERMINAL, message[:512]

    lower = message.casefold()
    cls_name = type(exc_or_message).__name__ if isinstance(exc_or_message, BaseException) else ""
    if cls_name in {"StatusUnavailable", "DeskBusy", "CatalogueDeferred", "RateLimited"}:
        return ErrorClass.RETRYABLE, message[:512]
    retryable_tokens = (
        "timed out",
        "timeout",
        "temporarily unavailable",
        "unavailable",
        "deferred",
        "rate limit",
        "too many requests",
        "connection reset",
        "connection refused",
        "interrupted",
        "try again",
    )
    if any(token in lower for token in retryable_tokens):
        return ErrorClass.RETRYABLE, message[:512]
    terminal_tokens = (
        "refused",
        "rejected",
        "policy",
        "unauthorized",
        "forbidden",
        "invalid",
        "mismatch",
        "differs from",
        "different official lease",
        "not found",
        "conflict",
        "claims closed",
    )
    if any(token in lower for token in terminal_tokens):
        return ErrorClass.TERMINAL, message[:512]
    if isinstance(exc_or_message, (ValueError, KeyError, PermissionError)):
        return ErrorClass.TERMINAL, message[:512]
    return ErrorClass.RETRYABLE, message[:512]


def compute_backoff_delay(
    attempt: int,
    *,
    base_seconds: float = DEFAULT_BASE_BACKOFF_SECONDS,
    max_seconds: float = DEFAULT_MAX_BACKOFF_SECONDS,
    jitter_ratio: float = DEFAULT_JITTER_RATIO,
    rng: random.Random | None = None,
) -> float:
    """Compute bounded exponential backoff with jitter for retryable failures."""
    if base_seconds < 0 or max_seconds < 0:
        raise ValueError("backoff bounds must be non-negative")
    if not 0.0 <= jitter_ratio <= 1.0:
        raise ValueError("jitter_ratio must be within [0.0, 1.0]")
    if base_seconds == 0 or max_seconds == 0:
        return 0.0
    exponent = max(0, int(attempt) - 1)
    raw = min(float(max_seconds), float(base_seconds) * (2.0 ** exponent))
    if jitter_ratio == 0.0:
        return raw
    generator = rng if rng is not None else random.SystemRandom()
    factor = generator.uniform(1.0 - jitter_ratio, 1.0 + jitter_ratio)
    return max(0.0, min(float(max_seconds), raw * factor))


def _empty_outbox() -> dict:
    return {
        "schema_version": 1,
        "entries": {},
        "stats": {
            "enqueued": 0,
            "duplicate_suppressed": 0,
            "dispatched": 0,
            "reconciled": 0,
            "reconciled_from_recovery": 0,
            "retried": 0,
            "dead_lettered": 0,
        },
    }


def _normalize_outbox(doc: dict | None) -> dict:
    base = _empty_outbox()
    if not isinstance(doc, dict):
        return base
    entries = doc.get("entries")
    stats = doc.get("stats")
    if isinstance(entries, dict):
        base["entries"] = {k: dict(v) for k, v in entries.items() if isinstance(k, str) and isinstance(v, dict)}
    if isinstance(stats, dict):
        for key in base["stats"]:
            raw = stats.get(key, 0)
            base["stats"][key] = int(raw) if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0 else 0
    return base


def _prune_terminal_entries(doc: dict, max_terminal: int) -> None:
    if max_terminal < 0:
        return
    terminal_keys = [
        (float(entry.get("updated_at", 0.0)), key)
        for key, entry in doc["entries"].items()
        if entry.get("state") in {OutboxState.RECONCILED.value, OutboxState.FAILED_TERMINAL.value}
    ]
    excess = len(terminal_keys) - max_terminal
    if excess <= 0:
        return
    terminal_keys.sort()
    for _, key in terminal_keys[:excess]:
        doc["entries"].pop(key, None)


def _sanitize_error(text: str) -> str:
    return str(text or "").strip().replace("\r\n", "\n")[:512]


@dataclass(frozen=True)
class RemoteProbeResult:
    """Result of querying external Goldbach status for an in-flight/ambiguous intent."""

    accepted: bool = False
    remote_ref: str = ""
    terminal_error: str = ""
    metadata: dict | None = None


class GoldbachOutboxStore:
    """PG-backed idempotent outbox ledger stored in ``runtime_settings`` via CAS."""

    def __init__(
        self,
        db,
        *,
        setting_name: str = OUTBOX_SETTING_NAME,
        max_terminal_entries: int = DEFAULT_MAX_TERMINAL_ENTRIES,
        max_cas_retries: int = 8,
    ):
        self.db = db
        self.setting_name = setting_name
        self.max_terminal_entries = max_terminal_entries
        self.max_cas_retries = max(1, int(max_cas_retries))

    def _read(self) -> tuple[dict, int]:
        with self.db.transaction(write=False) as conn:
            doc, version = goldbach_policy.read_setting(conn, self.setting_name, None)
        return _normalize_outbox(doc), version

    def _mutate(self, updater):
        for attempt in range(self.max_cas_retries):
            try:
                with self.db.transaction(write=True) as conn:
                    raw, version = goldbach_policy.read_setting(conn, self.setting_name, None)
                    doc = _normalize_outbox(raw)
                    changed, result = updater(doc)
                    if not changed:
                        return result
                    _prune_terminal_entries(doc, self.max_terminal_entries)
                    goldbach_policy.save_setting(conn, self.setting_name, version, doc)
                    return result
            except StaleSetting:
                if attempt + 1 >= self.max_cas_retries:
                    raise
        raise StaleSetting("Goldbach outbox CAS retry limit exceeded")

    def enqueue_intent(
        self,
        action: str,
        task_id: str,
        *,
        artifact_sha256: str = "",
        submission_uuid: str = "",
        attempt_scope: str = "",
        payload: dict | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        now: float | None = None,
    ) -> tuple[dict, bool]:
        """Persist an external mutation intent before dispatch, suppressing duplicates."""
        if not isinstance(max_attempts, int) or isinstance(max_attempts, bool) or max_attempts < 1:
            raise ValueError("max_attempts must be a positive integer")
        key = make_idempotency_key(
            action,
            task_id,
            artifact_sha256=artifact_sha256,
            submission_uuid=submission_uuid,
            attempt_scope=attempt_scope,
        )
        resolved_uuid = submission_uuid.strip() or deterministic_submission_uuid(key)
        stamp = time.time() if now is None else float(now)
        safe_payload = copy.deepcopy(payload) if isinstance(payload, dict) else {}

        def _apply(doc: dict):
            existing = doc["entries"].get(key)
            if existing is not None:
                doc["stats"]["duplicate_suppressed"] += 1
                return True, (copy.deepcopy(existing), False)
            entry = {
                "idempotency_key": key,
                "submission_uuid": resolved_uuid,
                "action": action,
                "task_id": task_id,
                "artifact_sha256": artifact_sha256.strip(),
                "attempt_scope": attempt_scope.strip(),
                "state": OutboxState.PENDING.value,
                "attempts": 0,
                "max_attempts": max_attempts,
                "next_retry_at": 0.0,
                "remote_ref": "",
                "last_error": "",
                "error_class": "",
                "payload": safe_payload,
                "metadata": {},
                "created_at": stamp,
                "updated_at": stamp,
                "history": [{"state": OutboxState.PENDING.value, "at": stamp, "reason": "enqueued"}],
            }
            doc["entries"][key] = entry
            doc["stats"]["enqueued"] += 1
            return True, (copy.deepcopy(entry), True)

        return self._mutate(_apply)

    def get(self, idempotency_key: str) -> dict | None:
        doc, _ = self._read()
        entry = doc["entries"].get(idempotency_key)
        return copy.deepcopy(entry) if entry is not None else None

    def list_entries(
        self,
        *,
        states: set[str | OutboxState] | tuple[str | OutboxState, ...] | None = None,
        task_id: str | None = None,
        action: str | None = None,
    ) -> list[dict]:
        doc, _ = self._read()
        wanted = {s.value if isinstance(s, OutboxState) else s for s in states} if states is not None else None
        rows = []
        for entry in doc["entries"].values():
            if wanted is not None and entry.get("state") not in wanted:
                continue
            if task_id is not None and entry.get("task_id") != task_id:
                continue
            if action is not None and entry.get("action") != action:
                continue
            rows.append(copy.deepcopy(entry))
        rows.sort(key=lambda item: (float(item.get("created_at", 0.0)), item.get("idempotency_key", "")))
        return rows

    def transition(
        self,
        idempotency_key: str,
        target_state: str | OutboxState,
        *,
        expected_state: str | OutboxState | None = None,
        remote_ref: str | None = None,
        error: str | None = None,
        error_class: str | ErrorClass | None = None,
        next_retry_at: float | None = None,
        bump_attempt: bool = False,
        recovered: bool = False,
        reason: str = "",
        metadata: dict | None = None,
        now: float | None = None,
    ) -> dict:
        """Apply a validated state transition to an existing outbox entry."""
        stamp = time.time() if now is None else float(now)

        def _apply(doc: dict):
            entry = doc["entries"].get(idempotency_key)
            if entry is None:
                raise KeyError(idempotency_key)
            current = entry["state"]
            if expected_state is not None:
                expected_val = expected_state.value if isinstance(expected_state, OutboxState) else expected_state
                if current != expected_val:
                    raise StaleSetting(f"outbox entry {idempotency_key} state changed: {current!r} != {expected_val!r}")
            dst = validate_outbox_transition(current, target_state)
            entry["state"] = dst.value
            entry["updated_at"] = stamp
            if bump_attempt:
                entry["attempts"] = int(entry.get("attempts", 0)) + 1
            if remote_ref is not None:
                entry["remote_ref"] = str(remote_ref)[:200]
            if error is not None:
                entry["last_error"] = _sanitize_error(error)
            elif dst in {OutboxState.REMOTE_ACCEPTED, OutboxState.RECONCILED}:
                entry["last_error"] = ""
                entry["error_class"] = ""
            if error_class is not None:
                entry["error_class"] = error_class.value if isinstance(error_class, ErrorClass) else str(error_class)
            if next_retry_at is not None:
                entry["next_retry_at"] = float(next_retry_at)
            elif dst in {OutboxState.DISPATCHING, OutboxState.REMOTE_ACCEPTED, OutboxState.RECONCILED, OutboxState.FAILED_TERMINAL}:
                entry["next_retry_at"] = 0.0
            if isinstance(metadata, dict) and metadata:
                merged_meta = dict(entry.get("metadata") or {})
                merged_meta.update(copy.deepcopy(metadata))
                entry["metadata"] = merged_meta
            history = list(entry.get("history") or [])
            history.append({"state": dst.value, "at": stamp, "reason": _sanitize_error(reason)})
            entry["history"] = history[-MAX_OUTBOX_HISTORY:]
            if dst == OutboxState.DISPATCHING:
                doc["stats"]["dispatched"] += 1
            elif dst == OutboxState.RECONCILED:
                doc["stats"]["reconciled"] += 1
                if recovered or (entry.get("metadata") or {}).get("recovered"):
                    doc["stats"]["reconciled_from_recovery"] += 1
            elif dst == OutboxState.FAILED_RETRYABLE:
                doc["stats"]["retried"] += 1
            elif dst == OutboxState.FAILED_TERMINAL:
                doc["stats"]["dead_lettered"] += 1
            return True, copy.deepcopy(entry)

        return self._mutate(_apply)

    def begin_dispatch(self, idempotency_key: str, *, now: float | None = None, reason: str = "dispatch") -> tuple[dict, bool]:
        """Atomically move a ready ``PENDING``/``FAILED_RETRYABLE`` entry to ``DISPATCHING``."""
        stamp = time.time() if now is None else float(now)

        def _apply(doc: dict):
            entry = doc["entries"].get(idempotency_key)
            if entry is None:
                raise KeyError(idempotency_key)
            state = entry["state"]
            if state == OutboxState.FAILED_RETRYABLE.value and stamp < float(entry.get("next_retry_at", 0.0)):
                return False, (copy.deepcopy(entry), False)
            if state not in {OutboxState.PENDING.value, OutboxState.FAILED_RETRYABLE.value}:
                return False, (copy.deepcopy(entry), False)
            validate_outbox_transition(state, OutboxState.DISPATCHING)
            entry["state"] = OutboxState.DISPATCHING.value
            entry["attempts"] = int(entry.get("attempts", 0)) + 1
            entry["next_retry_at"] = 0.0
            entry["updated_at"] = stamp
            history = list(entry.get("history") or [])
            history.append({"state": OutboxState.DISPATCHING.value, "at": stamp, "reason": _sanitize_error(reason)})
            entry["history"] = history[-MAX_OUTBOX_HISTORY:]
            doc["stats"]["dispatched"] += 1
            return True, (copy.deepcopy(entry), True)

        return self._mutate(_apply)

    def record_remote_accepted(
        self,
        idempotency_key: str,
        *,
        remote_ref: str = "",
        recovered: bool = False,
        reason: str = "remote_accepted",
        metadata: dict | None = None,
        now: float | None = None,
    ) -> dict:
        """Record remote acceptance (idempotent if already ``REMOTE_ACCEPTED``)."""
        existing = self.get(idempotency_key)
        if existing is None:
            raise KeyError(idempotency_key)
        if existing["state"] == OutboxState.REMOTE_ACCEPTED.value:
            return existing
        meta = dict(metadata or {})
        if recovered:
            meta["recovered"] = True
        return self.transition(
            idempotency_key,
            OutboxState.REMOTE_ACCEPTED,
            remote_ref=remote_ref,
            recovered=recovered,
            reason=reason,
            metadata=meta or None,
            now=now,
        )

    def mark_reconciled(
        self,
        idempotency_key: str,
        *,
        remote_ref: str | None = None,
        reason: str = "reconciled",
        metadata: dict | None = None,
        now: float | None = None,
    ) -> dict:
        """Advance a ``REMOTE_ACCEPTED`` entry to ``RECONCILED`` (idempotent if already reconciled)."""
        existing = self.get(idempotency_key)
        if existing is None:
            raise KeyError(idempotency_key)
        if existing["state"] == OutboxState.RECONCILED.value:
            return existing
        return self.transition(
            idempotency_key,
            OutboxState.RECONCILED,
            remote_ref=remote_ref,
            reason=reason,
            metadata=metadata,
            now=now,
        )

    def record_failure(
        self,
        idempotency_key: str,
        exc_or_message: BaseException | str,
        *,
        status_code: int | None = None,
        retry_after: float | None = None,
        base_backoff: float = DEFAULT_BASE_BACKOFF_SECONDS,
        max_backoff: float = DEFAULT_MAX_BACKOFF_SECONDS,
        jitter_ratio: float = DEFAULT_JITTER_RATIO,
        rng: random.Random | None = None,
        now: float | None = None,
    ) -> dict:
        """Classify failure and transition to ``FAILED_RETRYABLE`` (with backoff) or ``FAILED_TERMINAL``."""
        stamp = time.time() if now is None else float(now)
        err_class, detail = classify_external_error(exc_or_message, status_code=status_code)
        existing = self.get(idempotency_key)
        if existing is None:
            raise KeyError(idempotency_key)
        attempts = int(existing.get("attempts", 0))
        max_attempts = int(existing.get("max_attempts", DEFAULT_MAX_ATTEMPTS))
        exhausted = attempts >= max_attempts
        if err_class == ErrorClass.TERMINAL or exhausted:
            reason = "terminal_rejection" if err_class == ErrorClass.TERMINAL else "retry_budget_exhausted"
            return self.transition(
                idempotency_key,
                OutboxState.FAILED_TERMINAL,
                error=detail,
                error_class=err_class,
                reason=reason,
                now=stamp,
            )
        delay = compute_backoff_delay(
            max(1, attempts),
            base_seconds=base_backoff,
            max_seconds=max_backoff,
            jitter_ratio=jitter_ratio,
            rng=rng,
        )
        if retry_after is not None:
            delay = max(delay, max(0.0, float(retry_after) - stamp))
        return self.transition(
            idempotency_key,
            OutboxState.FAILED_RETRYABLE,
            error=detail,
            error_class=err_class,
            next_retry_at=stamp + delay,
            reason="retryable_failure",
            now=stamp,
        )

    def metrics(self) -> dict:
        """Return a read-only diagnostic summary of the outbox ledger."""
        doc, version = self._read()
        by_state = {state.value: 0 for state in OutboxState}
        for entry in doc["entries"].values():
            state = entry.get("state")
            if state in by_state:
                by_state[state] += 1
        active = sum(
            by_state[s.value]
            for s in (
                OutboxState.PENDING,
                OutboxState.DISPATCHING,
                OutboxState.REMOTE_ACCEPTED,
                OutboxState.FAILED_RETRYABLE,
            )
        )
        return {
            "version": version,
            "total": len(doc["entries"]),
            "active": active,
            "by_state": by_state,
            "stats": dict(doc["stats"]),
        }

    def snapshot(self) -> dict:
        doc, version = self._read()
        return {"version": version, "entries": copy.deepcopy(doc["entries"]), "stats": dict(doc["stats"])}


class OutboxReconciler:
    """Crash- and timeout-safe coordinator for idempotent external Goldbach mutations."""

    def __init__(
        self,
        store: GoldbachOutboxStore,
        *,
        base_backoff: float = DEFAULT_BASE_BACKOFF_SECONDS,
        max_backoff: float = DEFAULT_MAX_BACKOFF_SECONDS,
        jitter_ratio: float = DEFAULT_JITTER_RATIO,
        rng: random.Random | None = None,
    ):
        self.store = store
        self.base_backoff = base_backoff
        self.max_backoff = max_backoff
        self.jitter_ratio = jitter_ratio
        self.rng = rng

    def execute(
        self,
        *,
        action: str,
        task_id: str,
        dispatch,
        local_commit=None,
        probe_remote=None,
        artifact_sha256: str = "",
        submission_uuid: str = "",
        attempt_scope: str = "",
        payload: dict | None = None,
        max_attempts: int = DEFAULT_MAX_ATTEMPTS,
        now: float | None = None,
    ) -> tuple[dict, str]:
        """Persist intent, reconcile prior crashes/timeouts, dispatch idempotently, and commit locally."""
        stamp = time.time() if now is None else float(now)
        entry, _ = self.store.enqueue_intent(
            action,
            task_id,
            artifact_sha256=artifact_sha256,
            submission_uuid=submission_uuid,
            attempt_scope=attempt_scope,
            payload=payload,
            max_attempts=max_attempts,
            now=stamp,
        )
        key = entry["idempotency_key"]
        state = entry["state"]

        if state == OutboxState.RECONCILED.value:
            return entry, "reconciled"
        if state == OutboxState.FAILED_TERMINAL.value:
            return entry, "terminal"

        if state == OutboxState.REMOTE_ACCEPTED.value:
            if local_commit is not None:
                local_commit(entry)
            reconciled = self.store.mark_reconciled(key, reason="recovered_local_commit", now=stamp)
            return reconciled, "reconciled"

        if state in {OutboxState.DISPATCHING.value, OutboxState.FAILED_RETRYABLE.value}:
            if probe_remote is not None:
                try:
                    probe = probe_remote(entry)
                except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
                    if state == OutboxState.DISPATCHING.value:
                        updated = self.store.record_failure(
                            key,
                            exc,
                            base_backoff=self.base_backoff,
                            max_backoff=self.max_backoff,
                            jitter_ratio=self.jitter_ratio,
                            rng=self.rng,
                            now=stamp,
                        )
                        return updated, "deferred" if updated["state"] == OutboxState.FAILED_RETRYABLE.value else "terminal"
                    return entry, "deferred"
                if isinstance(probe, RemoteProbeResult):
                    if probe.accepted:
                        accepted = self.store.record_remote_accepted(
                            key,
                            remote_ref=probe.remote_ref,
                            recovered=True,
                            reason="remote_probe_confirmed",
                            metadata=probe.metadata,
                            now=stamp,
                        )
                        if local_commit is not None:
                            local_commit(accepted)
                        reconciled = self.store.mark_reconciled(
                            key,
                            remote_ref=probe.remote_ref or accepted["remote_ref"],
                            reason="reconciled_after_probe",
                            now=stamp,
                        )
                        return reconciled, "reconciled"
                    if probe.terminal_error:
                        terminal = self.store.transition(
                            key,
                            OutboxState.FAILED_TERMINAL,
                            error=probe.terminal_error,
                            error_class=ErrorClass.TERMINAL,
                            reason="remote_probe_terminal",
                            now=stamp,
                        )
                        return terminal, "terminal"
            if state == OutboxState.DISPATCHING.value:
                entry = self.store.record_failure(
                    key,
                    TimeoutError("interrupted mid-dispatch"),
                    base_backoff=0.0,
                    max_backoff=0.0,
                    jitter_ratio=0.0,
                    now=stamp,
                )
                if entry["state"] == OutboxState.FAILED_TERMINAL.value:
                    return entry, "terminal"

        entry, acquired = self.store.begin_dispatch(key, now=stamp)
        if not acquired:
            return entry, "deferred"

        try:
            remote_ref = dispatch(entry)
        except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as exc:
            status_code = getattr(exc, "code", None) if isinstance(exc, HTTPError) else None
            retry_after = getattr(exc, "retry_at", None)
            failed = self.store.record_failure(
                key,
                exc,
                status_code=status_code,
                retry_after=retry_after,
                base_backoff=self.base_backoff,
                max_backoff=self.max_backoff,
                jitter_ratio=self.jitter_ratio,
                rng=self.rng,
                now=stamp,
            )
            return failed, "deferred" if failed["state"] == OutboxState.FAILED_RETRYABLE.value else "terminal"

        accepted = self.store.record_remote_accepted(
            key,
            remote_ref="" if remote_ref is None else str(remote_ref),
            reason="dispatch_accepted",
            now=stamp,
        )
        if local_commit is not None:
            local_commit(accepted)
        reconciled = self.store.mark_reconciled(
            key,
            remote_ref=accepted["remote_ref"],
            reason="local_committed",
            now=stamp,
        )
        return reconciled, "reconciled"


def _empty_sync_state() -> dict:
    return {
        "schema_version": 1,
        "last_full_sync_at": 0.0,
        "last_priority_sync_at": 0.0,
        "retry_after": 0.0,
        "full_sync_runs": 0,
        "priority_sync_runs": 0,
        "priority_checks": 0,
        "grace_period_pauses": 0,
        "fast_retirements": 0,
        "rate_limit_deferrals": 0,
    }


def _normalize_sync_state(doc: dict | None) -> dict:
    base = _empty_sync_state()
    if not isinstance(doc, dict):
        return base
    for key in ("last_full_sync_at", "last_priority_sync_at", "retry_after"):
        raw = doc.get(key, 0.0)
        if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw >= 0:
            base[key] = float(raw)
    for key in (
        "full_sync_runs",
        "priority_sync_runs",
        "priority_checks",
        "grace_period_pauses",
        "fast_retirements",
        "rate_limit_deferrals",
    ):
        raw = doc.get(key, 0)
        if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
            base[key] = raw
    return base


class GoldbachSyncStateStore:
    """PG-backed two-tier sync telemetry and rate-limit cursor in ``runtime_settings``."""

    def __init__(self, db, *, setting_name: str = SYNC_STATE_SETTING_NAME, max_cas_retries: int = 8):
        self.db = db
        self.setting_name = setting_name
        self.max_cas_retries = max(1, int(max_cas_retries))

    def snapshot(self) -> dict:
        with self.db.transaction(write=False) as conn:
            raw, version = goldbach_policy.read_setting(conn, self.setting_name, None)
        return {**_normalize_sync_state(raw), "version": version}

    def _mutate(self, updater) -> dict:
        for attempt in range(self.max_cas_retries):
            try:
                with self.db.transaction(write=True) as conn:
                    raw, version = goldbach_policy.read_setting(conn, self.setting_name, None)
                    doc = _normalize_sync_state(raw)
                    updater(doc)
                    goldbach_policy.save_setting(conn, self.setting_name, version, doc)
                    return {**doc, "version": version + 1}
            except StaleSetting:
                if attempt + 1 >= self.max_cas_retries:
                    raise
        raise StaleSetting("Goldbach sync state CAS retry limit exceeded")

    def get_retry_after(self) -> float:
        return self.snapshot()["retry_after"]

    def set_retry_after(self, retry_at: float) -> dict:
        def _apply(doc: dict):
            doc["retry_after"] = max(doc["retry_after"], float(retry_at))
            doc["rate_limit_deferrals"] += 1

        return self._mutate(_apply)

    def clear_retry_after(self) -> dict:
        def _apply(doc: dict):
            doc["retry_after"] = 0.0

        return self._mutate(_apply)

    def record_sync_run(
        self,
        tier: str,
        *,
        checked: int = 0,
        grace_pauses: int = 0,
        retirements: int = 0,
        now: float | None = None,
    ) -> dict:
        if tier not in {"full", "priority"}:
            raise ValueError(f"invalid sync tier: {tier!r}")
        stamp = time.time() if now is None else float(now)

        def _apply(doc: dict):
            if tier == "full":
                doc["last_full_sync_at"] = stamp
                doc["full_sync_runs"] += 1
            else:
                doc["last_priority_sync_at"] = stamp
                doc["priority_sync_runs"] += 1
                doc["priority_checks"] += max(0, int(checked))
            doc["grace_period_pauses"] += max(0, int(grace_pauses))
            doc["fast_retirements"] += max(0, int(retirements))

        return self._mutate(_apply)

    def should_run_tier(self, tier: str, interval: float, *, now: float | None = None) -> bool:
        if tier not in {"full", "priority"}:
            raise ValueError(f"invalid sync tier: {tier!r}")
        stamp = time.time() if now is None else float(now)
        state = self.snapshot()
        if state["retry_after"] > stamp:
            return False
        key = "last_full_sync_at" if tier == "full" else "last_priority_sync_at"
        return stamp - state[key] >= max(0.0, float(interval))


def list_priority_sync_tasks(conn, *, now: float | None = None, limit: int = 64) -> list[dict]:
    """Read-only query of Goldbach tasks eligible for high-frequency lightweight status sync."""
    stamp = time.time() if now is None else float(now)
    bounded_limit = max(1, min(int(limit), 256))
    rows = conn.execute(
        """SELECT * FROM (
            SELECT t.task_id, t.module_name, t.frozen_statement, t.backend, t.status,
                   t.dispatch_enabled, t.priority, t.tags,
                   COALESCE(s.enabled, 0) AS research_enabled,
                   (SELECT COUNT(*) FROM nodes n
                    WHERE n.task_id = t.task_id AND n.status = 'LEASED'
                      AND (n.lease_expires_at IS NULL OR n.lease_expires_at > ?)) AS leased_nodes,
                   (SELECT COUNT(*) FROM explorations w
                    WHERE w.task_id = t.task_id AND w.status = 'LEASED'
                      AND (w.expires_at IS NULL OR w.expires_at > ?)) AS leased_explorations,
                   EXISTS(SELECT 1 FROM task_notes fn
                          WHERE fn.task_id = t.task_id AND fn.author_role = 'host'
                            AND fn.kind = 'goldbach_focus_selected') AS focused,
                   EXISTS(SELECT 1 FROM task_notes gp
                          WHERE gp.task_id = t.task_id AND gp.author_role = 'host'
                            AND gp.kind = 'goldbach_grace_period') AS grace_paused
            FROM tasks t
            LEFT JOIN exploration_settings s ON s.task_id = t.task_id
            WHERE t.task_id LIKE 'L-%'
              AND t.status IN ('ACTIVE', 'GOLDBACH_STANDBY', 'MERGED', 'PREFLIGHT_PASSED')
        ) AS q
        WHERE q.leased_nodes > 0
           OR q.leased_explorations > 0
           OR q.focused
           OR q.grace_paused
           OR (q.priority >= ? AND q.status IN ('ACTIVE', 'GOLDBACH_STANDBY'))
        ORDER BY (q.leased_nodes + q.leased_explorations) DESC, q.focused DESC, q.priority DESC, q.task_id ASC
        LIMIT ?""",
        (stamp, stamp, _PRIORITY_HIGH_THRESHOLD, bounded_limit),
    ).fetchall()
    result = []
    for row in rows:
        item = dict(row)
        item["leased_nodes"] = int(item["leased_nodes"])
        item["leased_explorations"] = int(item["leased_explorations"])
        item["focused"] = bool(item["focused"])
        item["grace_paused"] = bool(item["grace_paused"])
        item["research_enabled"] = bool(item["research_enabled"])
        result.append(item)
    return result


def gateway_priority_snapshot(settings, *, limit: int = 64, now: float | None = None) -> dict:
    """Read-only snapshot of priority/leased Goldbach tasks and outbox/sync diagnostics."""
    service = settings.service
    with service.db.transaction(write=False) as conn:
        priority_tasks = list_priority_sync_tasks(conn, now=now, limit=limit)
    outbox = GoldbachOutboxStore(service.db).metrics()
    sync_state = GoldbachSyncStateStore(service.db).snapshot()
    return {
        "priority_tasks": [row["task_id"] for row in priority_tasks],
        "leased_tasks": [
            row["task_id"]
            for row in priority_tasks
            if row["leased_nodes"] > 0 or row["leased_explorations"] > 0
        ],
        "outbox": outbox,
        "sync_state": sync_state,
    }


def gateway_snapshot(settings, task_id=None, *, submit_format=None):
    with settings.lock:
        settings.refresh()
        result = {
            "account": settings.goldbach_account,
            "mode": settings.goldbach_claim_mode,
            "submit_format": submit_format or settings.goldbach_submit_format,
        }
    service = settings.service
    with service.db.transaction(write=False) as conn:
        if task_id is None:
            rows = conn.execute(
                """SELECT t.task_id FROM tasks t JOIN nodes n USING(task_id)
                WHERE t.backend='lean' AND t.task_id LIKE 'L-%' AND n.status IN ('DECOMPOSED','VERIFIED')
                GROUP BY t.task_id ORDER BY (t.merged_source IS NOT NULL) DESC,t.task_id"""
            )
            return {**result, "candidates": [row[0] for row in rows]}
        # This path looks up one task and one certificate by primary key. Use
        # the same verified artifact once for readiness and source visibility.
        task = conn.execute(
            """WITH snapshot AS MATERIALIZED (
                SELECT t.task_id,t.backend,t.frozen_statement,t.shared_prelude,t.module_name,t.imports,
                    t.merge_version,t.status,t.dispatch_enabled,t.tags,t.merged_source,n.node_id AS root,
                    EXISTS(SELECT 1 FROM nodes p WHERE p.task_id=t.task_id
                           AND p.status IN ('DECOMPOSED','VERIFIED') AND
                           (SELECT v.backend='lean' AND v.compiler_checked!=0 AND v.ok!=0 FROM verifications v
                            WHERE v.node_id=p.node_id AND v.tier='L1' ORDER BY v.run_id DESC LIMIT 1)) AS progress,
                    EXISTS(SELECT 1 FROM certificate_jobs c WHERE c.task_id=t.task_id AND c.status='READY'
                           AND c.merge_version=t.merge_version
                           AND t.merged_source<>''
                           AND c.source_sha256=encode(sha256(convert_to(t.merged_source,'UTF8')),'hex')
                           AND c.dependency_json IS JSON ARRAY
                           AND CASE WHEN octet_length(c.artifact) BETWEEN ? AND ?
                                    AND substring(c.artifact from 1 for ?)=?
                               THEN c.artifact_sha256=encode(sha256(c.artifact),'hex')
                               ELSE FALSE END) AS certificate_ready,
                    (t.status='PREFLIGHT_PASSED' AND
                       (SELECT v.backend='docker' AND v.compiler_checked!=0 AND v.ok!=0 FROM verifications v
                        WHERE v.node_id=n.node_id AND v.tier='L2' ORDER BY v.run_id DESC LIMIT 1)) AS preflight_ready
                FROM tasks t JOIN nodes n ON n.task_id=t.task_id AND n.parent_node_id IS NULL
                WHERE t.task_id=?
            )
            SELECT task_id,backend,frozen_statement,shared_prelude,module_name,imports,merge_version,
                status,dispatch_enabled,tags,root,progress,certificate_ready,
                CASE WHEN backend='lean' AND (preflight_ready OR certificate_ready) THEN merged_source END AS source
            FROM snapshot""",
            (len(KPROOF_MAGIC) + 1, MAX_KPROOF_BYTES, len(KPROOF_MAGIC), KPROOF_MAGIC, task_id),
        ).fetchone()
    if task is None:
        raise KeyError(task_id)
    task = dict(task)
    task["catalogue_paused"] = CATALOGUE_PAUSE_TAG in json.loads(task.pop("tags"))
    if result["submit_format"] == "kproof" and not (settings.certificates_enabled and task["certificate_ready"]):
        task["source"] = None
    return {**result, **task, "imports": json.loads(task["imports"])}


def _validate_summary_block(block, *, label: str) -> dict:
    if not isinstance(block, dict) or len(block) > 32:
        raise ValueError(f"invalid gateway {label}")
    cleaned = {}
    for key, value in block.items():
        if not isinstance(key, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,64}", key):
            raise ValueError(f"invalid gateway {label} key")
        if isinstance(value, (bool, int, float)) or (isinstance(value, str) and len(value) <= 256):
            cleaned[key] = value
        elif isinstance(value, dict) and len(value) <= 16:
            nested = {}
            for nk, nv in value.items():
                if not isinstance(nk, str) or not re.fullmatch(r"[A-Za-z0-9_]{1,64}", nk):
                    raise ValueError(f"invalid gateway {label} nested key")
                if type(nv) not in (int, float):
                    raise ValueError(f"invalid gateway {label} nested value")
                nested[nk] = nv
            cleaned[key] = nested
        else:
            raise ValueError(f"invalid gateway {label} value")
    return cleaned


def gateway_report(body):
    allowed_keys = {"jobs", "outbox", "sync_metrics"}
    if (
        not isinstance(body, dict)
        or "jobs" not in body
        or not set(body).issubset(allowed_keys)
        or not isinstance(body["jobs"], list)
        or len(body["jobs"]) > 100
    ):
        raise ValueError("invalid gateway report")
    for job in body["jobs"]:
        if not isinstance(job, dict) or set(job) != {
            "task",
            "account",
            "state",
            "version",
            "submission_id",
            "published_sha",
            "diagnostic",
        }:
            raise ValueError("invalid gateway job")
        if (
            not GAP.fullmatch(job["task"])
            or len(job["task"]) > 200
            or not GITHUB_LOGIN.fullmatch(job["account"])
            or not isinstance(job["diagnostic"], str)
            or len(job["diagnostic"]) > 512
            or job["state"] not in GATEWAY_STATES
            or type(job["version"]) is not int
            or job["version"] < 0
            or not re.fullmatch(r"[A-Za-z0-9_-]{0,128}", job["submission_id"])
            or not re.fullmatch(r"(?:[a-f0-9]{40})?", job["published_sha"])
        ):
            raise ValueError("invalid gateway job fields")
    result = {"jobs": body["jobs"], "at": time.time()}
    if "outbox" in body:
        result["outbox"] = _validate_summary_block(body["outbox"], label="outbox")
    if "sync_metrics" in body:
        result["sync_metrics"] = _validate_summary_block(body["sync_metrics"], label="sync_metrics")
    return result
