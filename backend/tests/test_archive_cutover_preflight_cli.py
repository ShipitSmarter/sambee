"""CLI-level tests for the Archive V2 cutover preflight."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from sqlalchemy import text
from sqlalchemy.exc import OperationalError

from app.db.archive_cutover_preflight import create_read_only_engine

BACKEND_ROOT = Path(__file__).resolve().parents[1]


def _file_state(path: Path) -> tuple[str, int, int] | None:
    if not path.exists():
        return None
    stat = path.stat()
    return hashlib.sha256(path.read_bytes()).hexdigest(), stat.st_size, stat.st_mtime_ns


def test_preflight_cli_does_not_mutate_delete_mode_database(tmp_path: Path) -> None:
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    database_path = data_dir / "sambee.db"
    with closing(sqlite3.connect(database_path)) as connection, connection:
        assert connection.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        connection.execute("CREATE TABLE archive_operations (id TEXT PRIMARY KEY, contract_version TEXT NOT NULL)")
        connection.execute("INSERT INTO archive_operations VALUES ('v2-operation', 'V2')")

    files = (database_path, *(Path(f"{database_path}{suffix}") for suffix in ("-wal", "-shm", "-journal")))
    before = {path: _file_state(path) for path in files}
    environment = os.environ.copy()
    environment.pop("PYTEST_CURRENT_TEST", None)
    environment.pop("GITHUB_ACTIONS", None)
    environment["PYTHONPATH"] = os.pathsep.join(filter(None, (str(BACKEND_ROOT), environment.get("PYTHONPATH", ""))))
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-m", "app.db.archive_cutover_preflight"],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout) == {
        "archive_contract_version": "v2",
        "ready": True,
        "legacy_operations": [],
    }
    with closing(sqlite3.connect(f"file:{database_path}?mode=ro", uri=True)) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone() == ("delete",)
    assert {path: _file_state(path) for path in files} == before


def test_read_only_engine_stays_read_only_when_app_database_is_loaded(tmp_path: Path) -> None:
    database_path = tmp_path / "sambee.db"
    with closing(sqlite3.connect(database_path)) as connection, connection:
        assert connection.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",)
        connection.execute("CREATE TABLE archive_operations (id TEXT PRIMARY KEY)")
    files = (database_path, *(Path(f"{database_path}{suffix}") for suffix in ("-wal", "-shm", "-journal")))
    before = {path: _file_state(path) for path in files}
    engine = create_read_only_engine(database_path)
    try:
        with engine.connect() as connection:
            assert connection.execute(text("PRAGMA query_only")).scalar_one() == 1
            with pytest.raises(OperationalError):
                connection.execute(text("CREATE TABLE should_not_exist (id INTEGER)"))
    finally:
        engine.dispose()
    assert {path: _file_state(path) for path in files} == before


def test_preflight_cli_fails_clearly_when_database_is_missing(tmp_path: Path) -> None:
    environment = os.environ.copy()
    environment.pop("PYTEST_CURRENT_TEST", None)
    environment.pop("GITHUB_ACTIONS", None)
    environment["PYTHONPATH"] = os.pathsep.join(filter(None, (str(BACKEND_ROOT), environment.get("PYTHONPATH", ""))))
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    result = subprocess.run(
        [sys.executable, "-m", "app.db.archive_cutover_preflight"],
        cwd=tmp_path,
        env=environment,
        capture_output=True,
        check=False,
        text=True,
    )

    assert result.returncode != 0
    assert "Archive V2 cutover preflight database not found: data/sambee.db" in result.stderr
    assert not (tmp_path / "data" / "sambee.db").exists()
