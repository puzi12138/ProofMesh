"""Drive a release Worker against a local Rust Host and legacy admission fallback."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager, closing
from http.client import HTTPConnection
from urllib.error import HTTPError
from urllib.parse import urlsplit


MODULE = "Conjectures.Demo.ProofMeshWorkerAcceptance"
STATEMENT = "True"
SOURCE = f"import Mathlib\n\ntheorem {MODULE} : {STATEMENT} := by trivial\n"
MEMBER_ID = "pm274-acceptance"
WORKER_ID = "pm274-acceptance-worker"
PRIMARY_TASK = "pm274-true"
RENEWAL_TASK = "pm274-stale-epoch"
IMPORTS = ["Mathlib"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def free_port():
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        return listener.getsockname()[1]


@contextmanager
def host_process(command, cwd, env, port, log):
    with log.open("w+", encoding="utf8") as sink:
        with subprocess.Popen(command, cwd=cwd, env=env, stdout=sink, stderr=sink) as proc:
            try:
                deadline = time.monotonic() + 30
                while proc.poll() is None and time.monotonic() < deadline:
                    try:
                        with closing(HTTPConnection("127.0.0.1", port, timeout=1)) as conn:
                            conn.request("GET", "/api/runtime")
                            with conn.getresponse() as response:
                                if response.status == 200:
                                    break
                    except OSError:
                        pass
                    time.sleep(0.15)
                else:
                    raise RuntimeError(f"Host on {port} did not start; exit={proc.poll()}")
                yield
            except BaseException:
                sink.seek(0)
                print(sink.read()[-8000:], file=sys.stderr)
                raise
            finally:
                if proc.poll() is None:
                    proc.terminate()
                    try:
                        proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        proc.kill()


def insert_fixtures(db, policy, task_ids):
    imports = json.dumps(IMPORTS)
    with db.transaction() as conn:
        for order, task_id in enumerate(task_ids):
            conn.execute(
                """INSERT INTO tasks(
                       task_id, module_name, frozen_statement, imports, backend,
                       status, merged_source, merge_version, allowed_imports)
                   VALUES (?, ?, ?, ?, 'lean', 'MERGED', ?, 1, ?)""",
                (task_id, MODULE, STATEMENT, imports, SOURCE, imports),
            )
            conn.execute(
                """INSERT INTO certificate_jobs(
                       task_id, merge_version, source_sha256, baseline_id,
                       baseline_json, status, created_at, required_imports)
                   VALUES (?, 1, ?, ?, ?, 'QUEUED', ?, ?)""",
                (task_id, sha(SOURCE.encode()), policy.baseline_id,
                 json.dumps(policy.baseline), time.time() + order / 100, imports),
            )


def run_isolated(args):
    sys.path.insert(0, str(args.checkout))
    from proofmesh.admission import AdmissionPolicy
    from proofmesh.db import ProofMeshDB
    from proofmesh.pg import temporary_schema

    dsn = os.environ["PROOFMESH_DATABASE_URL"]
    if urlsplit(dsn).hostname != "127.0.0.1":
        raise ValueError("use only the isolated acceptance PostgreSQL instance on loopback")
    env = {name: value for name, value in os.environ.items() if not name.startswith("PROOFMESH_")}
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["PYTHONIOENCODING"] = "utf-8"
    token = "pm_" + secrets.token_urlsafe(24)
    baseline = {
        "lean_toolchain": "leanprover/lean4:v4.36.0",
        "lake_manifest_sha256": sha((args.lean_project / "lake-manifest.json").read_bytes()),
        "project_revision": subprocess.check_output(
            ["git", "-C", str(args.lean_project), "rev-parse", "HEAD"], text=True,
        ).strip(),
    }
    assert baseline["project_revision"] == "bd96a7ac3b133293ecc9a40451e1360cd34670b3"
    task_ids = [PRIMARY_TASK, RENEWAL_TASK]
    with tempfile.TemporaryDirectory(prefix="pm274-acceptance-") as temp, temporary_schema(dsn, prefix="pm274") as (_, schema):
        root = Path(temp)
        policy_path = root / "policy.json"
        policy_path.write_text(json.dumps({"baseline": baseline, "probes": {"project": IMPORTS},
                                          "session_seconds": 1800}), encoding="utf8")
        token_path = root / "token"
        token_path.write_text(token + "\n", encoding="ascii")
        token_path.chmod(0o600)
        roster = root / "roster.json"
        roster.write_text(json.dumps({token: {"member_id": MEMBER_ID, "role": "draft_verifier"}}), encoding="utf8")
        roster.chmod(0o600)
        fallback_port = free_port()
        fallback_command = [
            sys.executable, "-m", "proofmesh.cli", "serve", "--host", "127.0.0.1",
            "--port", str(fallback_port), "--db-schema", schema, "--state-dir", str(root),
            "--verifier-mode", "remote", "--verifier-backend", "lean", "--remote-l2",
            "--verifier-admission-policy", str(policy_path), "--tokens-file", str(roster),
        ]
        fallback_env = {**env, "PROOFMESH_DATABASE_URL": dsn, "PYTHONPATH": str(args.fallback)}
        with host_process(fallback_command, args.fallback, fallback_env, fallback_port, root / "fallback.log"):
            # Bootstrap via the fallback CLI, and only then use the canonical current schema.
            with closing(ProofMeshDB(dsn, schema=schema)) as db:
                policy = AdmissionPolicy(policy_path)
                insert_fixtures(db, policy, task_ids)
                rust_port = free_port()
                rust_env = {
                    **env,
                    "PROOFMESH_DATABASE_URL": dsn,
                    "PROOFMESH_RUST_PG_SCHEMA": schema,
                    "PROOFMESH_RUST_BIND": f"127.0.0.1:{rust_port}",
                    "PROOFMESH_RUST_ROUTES": "runtime,verifiers",
                    "PROOFMESH_RUST_BACKEND": "lean",
                    "PROOFMESH_RUST_BACKGROUND_TASKS": "false",
                    "PROOFMESH_FALLBACK_UPSTREAM": f"http://127.0.0.1:{fallback_port}",
                    "PROOFMESH_TOKENS_FILE": str(roster),
                }
                receipt_file = root / "worker-sent.kproof"
                with host_process([str(args.host)], args.checkout, rust_env, rust_port, root / "rust.log"):
                    driver = [sys.executable, "-I", __file__, "--worker-driver",
                              "--worker", str(args.worker), "--lean-project", str(args.lean_project),
                              "--url", f"http://127.0.0.1:{rust_port}", "--token-file", str(token_path),
                              "--policy", str(policy_path), "--receipt-file", str(receipt_file),
                              "--schema", schema]
                    driver_env = {**env, "PROOFMESH_DATABASE_URL": dsn}
                    subprocess.run(driver, cwd=args.checkout, env=driver_env, check=True, timeout=540)
                    rust_log = (root / "rust.log").read_text(encoding="utf8")
                    rust_log = re.sub(r"\x1b\[[0-9;]*m", "", rust_log)
                    routes = re.search(r"\broutes=(\[[^\n]*?\])", rust_log)
                    assert routes and set(json.loads(routes[1])) == {"runtime", "verifiers"}, rust_log
                    with db.transaction(write=False) as conn:
                        grant = conn.execute(
                            "SELECT tier, baseline_id FROM verifier_admissions WHERE worker_id=? AND member_id=?",
                            (WORKER_ID, MEMBER_ID),
                        ).fetchone()
                        assert grant is not None and (grant[0], grant[1]) == ("heavy", policy.baseline_id), grant
                        challenges = conn.execute(
                            "SELECT probe FROM verifier_admission_challenges WHERE worker_id=? AND consumed_at IS NOT NULL",
                            (WORKER_ID,),
                        ).fetchall()
                        assert challenges, "no real admission challenge was consumed"
                        assert all(json.loads(row[0])["allowed_imports"] == IMPORTS for row in challenges), challenges
                        sent = receipt_file.read_bytes()
                        assert sent.startswith(b"KPRF\x01")
                        for task_id in task_ids:
                            row = conn.execute(
                                "SELECT status, artifact, artifact_sha256, dependency_json, lease_epoch "
                                "FROM certificate_jobs WHERE task_id=?",
                                (task_id,),
                            ).fetchone()
                            assert row[0] == "READY" and row[4] >= 1, (task_id, row[0], row[4])
                            certificate = bytes(row[1])
                            assert certificate.startswith(b"KPRF\x01") and len(certificate) > 5
                            assert sha(certificate) == row[2]
                            assert isinstance(json.loads(row[3]), list)
                            if task_id == RENEWAL_TASK:
                                assert certificate == sent, "PostgreSQL bytes differ from the Worker completion payload"
                        slots = conn.execute(
                            "SELECT active_jobs FROM verifier_workers WHERE worker_id=?",
                            (WORKER_ID,),
                        ).fetchone()[0]
                        assert slots == 0, f"expected the certificate slots back, got {slots}"
                        print("Both KProof artifacts are READY with matching digests. The second matches the Worker payload byte for byte.", flush=True)
        print("Real heavy admission was issued via the legacy Python fallback after a consumed Mathlib challenge.", flush=True)


def claimed_state(conn):
    row = conn.execute(
        """SELECT to_jsonb(c), w.active_jobs FROM certificate_jobs c
           JOIN verifier_workers w USING (worker_id) WHERE c.task_id = %s""",
        (RENEWAL_TASK,),
    ).fetchone()
    assert row is not None and row[0]["status"] == "CLAIMED" and row[1] == 1
    return row


def expect_conflict(worker, conn, path, payload, label):
    before = claimed_state(conn)
    try:
        worker._post(path, payload)
    except HTTPError as error:
        if error.code != 409:
            raise
    else:
        raise AssertionError(f"Rust Host accepted {label} at {path}")
    assert claimed_state(conn) == before, f"{label} changed the job or its slot at {path}"


def report_runner(cgroup):
    meminfo = Path("/proc/meminfo").read_text().splitlines()
    memory = {line.split(":")[0]: int(line.split()[1]) // 1024 for line in meminfo
              if line.startswith(("MemTotal:", "MemAvailable:"))}
    limits = {}
    if cgroup is not None:
        for key in ("cpu.max", "memory.max", "memory.current", "memory.peak", "memory.events"):
            path = cgroup / key
            if path.is_file():
                limits[key] = path.read_text().strip()
    print("Runner memory (MiB), logical CPUs, and process cgroup evidence:",
          json.dumps({"memory": memory, "cpu_count": os.cpu_count(), "cgroup": str(cgroup),
                      "cgroup_files": limits}, sort_keys=True), flush=True)


def report_compile(label, result, options):
    evidence = dict(result.resource_limits or {})
    evidence.pop("memory_pressure", None)
    print(label, json.dumps({"ok": result.ok, "compiler_checked": result.compiler_checked,
                            "lean_options": options, "lean_compile_ms": result.lean_compile_ms,
                            "peak_rss_mib": result.peak_rss_mb, "resource_limits": evidence,
                            "diagnostic": result.lean_error_digest}, sort_keys=True), flush=True)


def observe_admission(verifier):
    observed = set()

    def measure(check, *, l2=False):
        def wrapped(source, signature, **kwargs):
            result = check(source, signature, **kwargs)
            stage = "L2 preflight" if l2 else ("L1 project" if kwargs.get("allow_sorry") else "L1 challenge")
            report_compile(f"Mathlib admission {stage}:", result, verifier._lean_options(l2))
            if result.ok and result.compiler_checked and source.splitlines()[0] == "import Mathlib":
                observed.add(stage)
            return result

        return wrapped

    verifier.verify = measure(verifier.verify)
    verifier.preflight = measure(verifier.preflight, l2=True)
    return observed


def run_driver(args):
    import psycopg
    from psycopg import sql

    sys.path.insert(0, str(args.worker))
    from proofmesh.verifier import cgroup_v2_dir
    from proofmesh.worker import VerifierWorker

    cgroup = cgroup_v2_dir()
    report_runner(cgroup)

    worker = VerifierWorker(
        args.url, token=args.token_file.read_text().strip(), worker_id=WORKER_ID,
        backend="lean", project_dir=args.lean_project, tier="heavy", admission=True,
        baseline_policy=args.policy, l1_sandbox="none", sandbox_external=True,
        l1_memory_limit="12g", max_concurrency=1, selfcheck_interval=0, l2_timeout=150, build=False,
    )
    assert worker.verifier.l2_memory_limit == "12g"
    print("Single-slot Worker budgets and certificate Lean options:",
          json.dumps({"L1": worker.verifier.slot_limits(), "L2": worker.verifier.slot_limits(True),
                      "certificate_lean_options": worker.verifier._lean_options(True)}, sort_keys=True), flush=True)
    observed = observe_admission(worker.verifier)
    worker._heartbeat()
    grant, tier = worker._claim_session()
    assert tier == "heavy" and grant.get("session"), "missing heavy admission session"
    assert observed == {"L1 challenge", "L1 project", "L2 preflight"}, observed
    print("The Worker obtained heavy admission after the Mathlib challenge, project probe, L2 preflight and KProof probe.", flush=True)
    assert worker.run_once(), "the packaged Worker did not complete the True task"
    print("The packaged Worker sent a result through its normal run_once claim and completion path.", flush=True)
    worker._heartbeat()
    job = worker._post("certificates/claim", {"worker_id": WORKER_ID, "lease_ttl_seconds": 240, **grant})["job"]
    assert isinstance(job, dict) and job["task_id"] == RENEWAL_TASK
    assert job["source"] == SOURCE and job["source_sha256"] == sha(SOURCE.encode("utf-8"))
    assert (job["module"], job["statement"], job["allowed_imports"]) == (MODULE, STATEMENT, IMPORTS)
    path = "certificates/" + job["task_id"]
    owner = {"worker_id": WORKER_ID, "merge_version": job["merge_version"],
             "lease_epoch": job["lease_epoch"], **grant}

    with psycopg.connect(os.environ["PROOFMESH_DATABASE_URL"], autocommit=True) as conn:
        conn.execute(sql.SQL("SET search_path TO {}").format(sql.Identifier(args.schema)))
        # Rotate admission as a real Worker while the original session still owns a job.
        # Admission retains that session for the in-flight job and issues a second valid one.
        with worker._lock:
            worker._active += 1
        worker._forget_grant(grant["session"])
        alternate, tier = worker._claim_session()
        assert tier == "heavy" and alternate.get("session") != grant["session"]
        scenarios = (
            ("an old lease epoch", {**owner, "lease_epoch": owner["lease_epoch"] - 1}),
            ("a different merge version", {**owner, "merge_version": owner["merge_version"] + 1}),
            ("a different active heavy session", {**owner, **alternate}),
        )
        for label, payload in scenarios:
            expect_conflict(worker, conn, path + "/heartbeat", payload, label)

        before, slots = claimed_state(conn)
        heartbeat = worker._post(path + "/heartbeat", {**owner, "lease_ttl_seconds": 600})
        assert heartbeat["ok"] is True and heartbeat["lease_expires_at"] > before["lease_expires_at"]
        after, new_slots = claimed_state(conn)
        assert after == {**before, "lease_expires_at": heartbeat["lease_expires_at"]} and new_slots == slots

        result = worker._certificate_result(job)
        assert "result" in result, result.get("error", "missing certificate result")
        for label, payload in scenarios:
            expect_conflict(worker, conn, path + "/complete", {**payload, **result}, label)
        wrong_source = {**result["result"], "source_sha256": "0" * 64}
        expect_conflict(worker, conn, path + "/complete", {**owner, "result": wrong_source}, "a different source digest")

        # Place the isolated fixture just beyond expiration instead of sleeping for the full TTL.
        expire = "UPDATE certificate_jobs SET lease_expires_at = %s WHERE task_id = %s"
        conn.execute(expire, (time.time() - 1, RENEWAL_TASK))
        try:
            expect_conflict(worker, conn, path + "/heartbeat", owner, "an expired lease")
            expect_conflict(worker, conn, path + "/complete", {**owner, **result}, "an expired lease")
        finally:
            conn.execute(expire, (after["lease_expires_at"], RENEWAL_TASK))

        assert worker._post(path + "/complete", {**owner, **result})["ok"] is True
    args.receipt_file.write_bytes(base64.b64decode(result["result"]["kproof"], validate=True))
    print("Rust Host rejected stale epoch, expired lease, different merge or session, and a mismatched source. "
          "The full PostgreSQL job row and occupied slot were unchanged after each rejection.", flush=True)
    report_runner(cgroup)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker-driver", action="store_true")
    parser.add_argument("--worker", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--lean-project", type=lambda p: Path(p).resolve(), required=True)
    for name in ("checkout", "fallback", "host", "token-file", "policy", "receipt-file"):
        parser.add_argument("--" + name, type=lambda p: Path(p).resolve())
    parser.add_argument("--url")
    parser.add_argument("--schema")
    args = parser.parse_args()
    if args.worker_driver:
        run_driver(args)
    else:
        run_isolated(args)


if __name__ == "__main__":
    main()
