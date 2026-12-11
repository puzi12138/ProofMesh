"""Observe the real GNU/Linux Lake child and the packaged verifier's verdict."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys


LIMIT_MESSAGE = "Lean reached its configured memory limit (-M)"
ABORT_LINE = (
    "libc++abi: terminating due to uncaught exception of type lean::memory_exception: "
    "excessive memory consumption detected at 'interpreter' "
    "(potential solution: increase memory consumption threshold)"
)
SIGNATURE = "theorem proofMeshAdmission : True"
MATHLIB_PROBE = f"import Mathlib\n{SIGNATURE} := by trivial\n"


def snapshot_cgroup(cgroup):
    evidence = {}
    if cgroup is not None:
        for name in ("cpu.max", "memory.events", "memory.max"):
            path = cgroup / name
            if path.is_file():
                evidence[name] = path.read_text().strip()
    return evidence


def observe_runner(verifier_module, stage):
    launcher = verifier_module.run_compiler
    calls = []

    def observed_launcher(command, *, output, **kwargs):
        status, peak = launcher(command, output=output, **kwargs)
        position = output.tell()
        output.seek(0)
        diagnostic = output.read(16_384).decode("utf-8", errors="replace")
        output.seek(position)
        record = {
            "stage": stage,
            "command": command,
            "exit_code": status,
            "peak_rss_mib": peak,
            "launcher_diagnostic": diagnostic,
        }
        print(json.dumps(record, sort_keys=True), flush=True)
        calls.append(record)
        return status, peak

    verifier_module.run_compiler = observed_launcher
    return launcher, calls


def exercise(verifier_module, verifier, label, check):
    launcher, calls = observe_runner(verifier_module, label)
    try:
        result = check()
    finally:
        verifier_module.run_compiler = launcher
    assert len(calls) == 1, calls
    observation = calls[0]
    argv = observation["command"]
    assert argv[:3] == ["lake", "env", "lean"], argv
    assert argv[argv.index("-M") + 1] == "6963", argv
    return result, observation


def check_abort(observation):
    assert observation["exit_code"] == 134, observation
    assert ABORT_LINE in observation["launcher_diagnostic"].splitlines(), observation


def main():
    artifact, project = (Path(arg).resolve() for arg in sys.argv[1:3])
    version, expected_commit = sys.argv[3:]
    manifest = json.loads(artifact.with_name("worker-bundle.json").read_text())
    digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
    assert manifest["engine_commit"] == expected_commit
    assert manifest["files"]["worker.pyz"]["sha256"] == digest
    sys.path.insert(0, str(artifact))

    import proofmesh.verifier as verifier_module

    assert Path(verifier_module.__file__).parent.parent == artifact, verifier_module.__file__
    cgroup = verifier_module.cgroup_v2_dir()
    before = snapshot_cgroup(cgroup)
    total_mib = int(next(line for line in Path("/proc/meminfo").read_text().splitlines()
                         if line.startswith("MemTotal:")).split()[1]) // 1024
    print(json.dumps({"version": version, "engine_commit": expected_commit, "archive_sha256": digest,
                      "ram_mib": total_mib, "cpus": os.cpu_count(), "cgroup": str(cgroup),
                      "limits": before}, sort_keys=True), flush=True)

    verifier = verifier_module.Verifier("lean", project_dir=project, max_concurrency=1,
                                        l1_sandbox="none", unsafe_host_l1=True)
    assert verifier.l1_memory_limit == "8g"
    assert verifier.l2_memory_limit == "12g"

    # Run the admission route's exact L1 compilation under both implementations.
    outcome, observation = exercise(verifier_module, verifier, f"{version}/Mathlib admission", lambda:
        verifier.verify(MATHLIB_PROBE, SIGNATURE, allow_sorry=True, allowed_imports=["Mathlib"]))
    receipt = outcome.receipt(provenance=True)
    fields = ("ok", "backend", "execution_class", "retryable", "counts_toward_job_outcome",
              "compiler_checked", "diagnostic", "failure_stage", "failure_source", "suggested_action")
    print("Public verification receipt:", json.dumps({k: receipt[k] for k in fields},
                                                     sort_keys=True), flush=True)
    check_abort(observation)
    assert not outcome.ok and outcome.backend == "lean" and not outcome.compiler_checked
    assert outcome.retryable and not outcome.counts_toward_job_outcome
    assert outcome.failure_stage is None and outcome.failure_source is None
    assert not (outcome.resource_limits or {}).get("compile_cgroup_oom_kill")
    expected_class = "ENV_FAULT" if version == "baseline" else "RESOURCE_LIMIT"
    assert outcome.execution_class == expected_class, receipt
    assert ABORT_LINE in outcome.diagnostic
    assert (LIMIT_MESSAGE in outcome.diagnostic) == (version == "patch"), receipt

    module, observation = exercise(verifier_module, verifier, f"{version}/Mathlib module", lambda:
        verifier.verify_module(MATHLIB_PROBE, declarations=["proofMeshAdmission"], allowed_imports=["Mathlib"]))
    check_abort(observation)
    module_fields = ("status", "exit_code", "errors", "compiler_checked", "launcher_invoked")
    print("Module verification result:", json.dumps({k: module[k] for k in module_fields},
                                                           sort_keys=True), flush=True)
    expected_status = "ERROR" if version == "baseline" else "RESOURCE_LIMIT"
    assert module["status"] == expected_status and module["exit_code"] == 134, module
    assert not module["compiler_checked"] and module["launcher_invoked"], module
    assert any(LIMIT_MESSAGE in line for line in module["errors"]) == (version == "patch"), module

    for target, body, class_name, status in (
        ("true", "trivial", None, 0),
        ("invalid proof", "exact False.elim (by trivial)", "LEAN_DIAG", 1),
    ):
        source = f"import Std\n{SIGNATURE} := by {body}\n"
        control, observation = exercise(verifier_module, verifier, f"{version}/Std {target}", lambda:
            verifier.verify(source, SIGNATURE, allow_sorry=True, allowed_imports=["Std"]))
        assert observation["exit_code"] == status, observation
        assert control.ok == (status == 0) and control.compiler_checked, control
        assert control.execution_class == class_name and not control.retryable, control
        assert control.counts_toward_job_outcome
    after = snapshot_cgroup(cgroup)
    if "memory.events" in before and "memory.events" in after:
        counters = lambda data: dict(line.split() for line in data["memory.events"].splitlines())
        for counter in ("oom", "oom_kill"):
            assert counters(before)[counter] == counters(after)[counter], (before, after)
    print(f"{version} assertions passed; cgroup evidence after:", json.dumps(after, sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
