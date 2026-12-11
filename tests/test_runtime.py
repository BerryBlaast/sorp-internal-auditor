"""F1: run ids, metadata contract, deterministic output, hash mismatch."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from sorp.runtime import (
    KillSwitchError,
    RunContext,
    dumps_deterministic,
    new_run_id,
    require_kill_switch,
    sha256_file,
    verify_config_hashes,
)

RUN_ID_RE = re.compile(r"^\d{8}T\d{6}\d{6}Z$")


def test_run_ids_are_unique_and_sortable() -> None:
    ids = [new_run_id() for _ in range(20)]
    assert len(set(ids)) == 20
    for run_id in ids:
        assert RUN_ID_RE.match(run_id)
    assert ids == sorted(ids)


def test_meta_json_contains_required_fields(tmp_path: Path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text("lab_id: X\n", encoding="utf-8")

    ctx = RunContext.create(tmp_path / "runs", lab_id="X", config_paths=[config])
    ctx.record_cmd(["nmap", "-sn"])
    meta = ctx.finalize(hosts=3)

    on_disk = json.loads((ctx.directory / "meta.json").read_text(encoding="utf-8"))
    for field in ("started_at", "ended_at", "config_hashes", "cmdlines"):
        assert field in on_disk
    assert on_disk["started_at"].endswith("Z")
    assert on_disk["ended_at"].endswith("Z")
    assert on_disk["cmdlines"] == [["nmap", "-sn"]]
    assert str(config) in on_disk["config_hashes"]
    assert meta["hosts"] == 3


def test_write_json_is_deterministic(tmp_path: Path) -> None:
    ctx = RunContext.create(tmp_path / "runs", lab_id="X")
    payload = {"b": [3, 1, 2], "a": {"z": 1, "y": 2}}
    first = ctx.write_json("x.json", payload).read_bytes()
    second = ctx.write_json("x.json", payload).read_bytes()
    assert first == second == dumps_deterministic(payload).encode("utf-8")
    assert b"\\u" not in first  # ensure_ascii=False


def test_hash_mismatch_detection(tmp_path: Path) -> None:
    config = tmp_path / "targets.yaml"
    config.write_text("lab_id: X\n", encoding="utf-8")
    meta = {"config_hashes": {str(config): sha256_file(config)}}
    assert verify_config_hashes(meta) == []

    config.write_text("lab_id: Y\n", encoding="utf-8")
    assert verify_config_hashes(meta) == [str(config)]


def test_missing_config_hashes_to_empty(tmp_path: Path) -> None:
    ctx = RunContext.create(tmp_path / "runs", lab_id="X", config_paths=[tmp_path / "nope.yaml"])
    assert ctx.meta["config_hashes"][str(tmp_path / "nope.yaml")] == ""


def test_kill_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SORP_KILL_SWITCH", raising=False)
    with pytest.raises(KillSwitchError):
        require_kill_switch()

    monkeypatch.setenv("SORP_KILL_SWITCH", "1")
    with pytest.raises(KillSwitchError):
        require_kill_switch()

    monkeypatch.setenv("SORP_KILL_SWITCH", "false")
    with pytest.raises(KillSwitchError):
        require_kill_switch()

    monkeypatch.setenv("SORP_KILL_SWITCH", "0")
    require_kill_switch()  # only the exact string "0" proceeds
