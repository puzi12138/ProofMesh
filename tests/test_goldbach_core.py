"""Core contract tests for Goldbach external sync, outbox state machine, and import_gap."""

from __future__ import annotations

import hashlib
from threading import Lock
from types import SimpleNamespace

import pytest

from proofmesh import goldbach_policy
from proofmesh.goldbach_host import (
    ErrorClass,
    GoldbachOutboxStore,
    GoldbachSyncStateStore,
    IllegalStateTransition,
    OutboxState,
    classify_external_error,
    deterministic_submission_uuid,
    gateway_snapshot,
    make_idempotency_key,
    validate_gateway_transition,
    validate_outbox_transition,
)
from proofmesh.goldbach_runtime import GoldbachSyncRuntime
from proofmesh.import_gap import normalize_goldbach_statement, public_gap
from proofmesh.verifier import Verifier


def test_goldbach_pure_contracts_and_state_machines():
    assert normalize_goldbach_statement("n%2 = 0") == "n % 2 = 0"
    gap = public_gap({
        "id": "L-demo-1",
        "module": "Conjectures.Demo.GapOne",
        "statement": "∀ n : Nat, n%2 = n%2",
        "imports": ["Mathlib"],
    })
    assert gap["task_id"] == "L-demo-1"
    assert gap["module_name"] == "Conjectures.Demo.GapOne"
    assert "n % 2" in gap["frozen_statement"]

    assert validate_outbox_transition(OutboxState.PENDING, OutboxState.DISPATCHING) is OutboxState.DISPATCHING
    with pytest.raises(IllegalStateTransition):
        validate_outbox_transition(OutboxState.RECONCILED, OutboxState.PENDING)
    assert validate_gateway_transition("claiming", "claimed") == "claimed"

    key = make_idempotency_key("submit", "L-demo-1", artifact_sha256="a" * 64)
    assert deterministic_submission_uuid(key) == deterministic_submission_uuid(key)
    err_class, _ = classify_external_error("HTTP 503 service unavailable", status_code=503)
    assert err_class is ErrorClass.RETRYABLE


def test_goldbach_pg_outbox_policy_sync_state_and_runtime(pg_db):
    goldbach_policy.publish_pool(pg_db, 2, ["L-demo-1", "L-demo-2"])
    snap = goldbach_policy.snapshot(pg_db, default_limit=2)
    assert snap["value"]["focus_limit"] == 2
    assert snap["candidates"] == ["L-demo-1", "L-demo-2"]

    outbox = GoldbachOutboxStore(pg_db)
    entry, created = outbox.enqueue_intent("submit", "L-demo-1", artifact_sha256="b" * 64, now=1000.0)
    assert created and entry["state"] == OutboxState.PENDING.value
    key = entry["idempotency_key"]
    _, dispatched = outbox.begin_dispatch(key, now=1001.0)
    assert dispatched
    outbox.record_remote_accepted(key, remote_ref="sub-1", now=1002.0)
    reconciled = outbox.mark_reconciled(key, now=1003.0)
    assert reconciled["state"] == OutboxState.RECONCILED.value

    sync_state = GoldbachSyncStateStore(pg_db)
    assert sync_state.should_run_tier("priority", 15.0, now=1000.0)
    sync_state.record_sync_run("priority", checked=1, now=1000.0)
    assert not sync_state.should_run_tier("priority", 15.0, now=1005.0)

    runtime = GoldbachSyncRuntime(pg_db, Verifier("mock"))
    task_id = runtime.create_task(
        task_id="L-demo-1",
        module_name="Conjectures.Demo.GapOne",
        frozen_statement="True",
        imports=[],
    )
    assert task_id == "L-demo-1"


def test_gateway_snapshot_requires_a_current_readable_certificate(pg_db):
    task_id = "L-certificate-fixture"
    source = "toy source"
    artifact = b"KPRF\x01\x00\xff\x80test"
    source_sha = hashlib.sha256(source.encode("utf-8")).hexdigest()
    artifact_sha = hashlib.sha256(artifact).hexdigest()
    settings = SimpleNamespace(
        lock=Lock(),
        refresh=lambda: None,
        goldbach_account="demo",
        goldbach_claim_mode="manual",
        goldbach_submit_format="kproof",
        certificates_enabled=True,
        service=SimpleNamespace(db=pg_db),
    )
    with pg_db.transaction() as conn:
        conn.execute(
            """INSERT INTO tasks(task_id,module_name,frozen_statement,imports,backend,status,merged_source,merge_version)
               VALUES (?,'Demo.Certificate','True','[]','lean','MERGED',?,2)""",
            (task_id, source),
        )
        conn.execute(
            """INSERT INTO nodes(task_id,node_id,statement,imports,status)
               VALUES (?,'fixture-root','True','[]','VERIFIED')""",
            (task_id,),
        )
        conn.execute(
            """INSERT INTO certificate_jobs(task_id,merge_version,source_sha256,baseline_id,baseline_json,
                   status,created_at,artifact_sha256,dependency_json)
               VALUES (?,2,?,'fixture','{}','READY',100,?,'[]')""",
            (task_id, source_sha, artifact_sha),
        )

    for case in (
        (2, source_sha, None, artifact_sha, "[]"),
        (2, source_sha, b"wrong format", hashlib.sha256(b"wrong format").hexdigest(), "[]"),
        (2, source_sha, artifact, "0" * 64, "[]"),
        (2, source_sha, artifact, artifact_sha, "not JSON"),
        (2, "0" * 64, artifact, artifact_sha, "[]"),
        (1, source_sha, artifact, artifact_sha, "[]"),
        (2, source_sha, artifact, artifact_sha, "[]"),
    ):
        with pg_db.transaction() as conn:
            conn.execute(
                """UPDATE certificate_jobs SET merge_version=?,source_sha256=?,artifact=?,
                       artifact_sha256=?,dependency_json=? WHERE task_id=?""",
                (*case, task_id),
            )
        ready = case == (2, source_sha, artifact, artifact_sha, "[]")
        for submit_format in ("kproof", "lean"):
            snapshot = gateway_snapshot(settings, task_id, submit_format=submit_format)
            assert snapshot["certificate_ready"] is ready
            assert snapshot["source"] == (source if ready else None)
