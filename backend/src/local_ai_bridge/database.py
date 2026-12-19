import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

SCHEMA = Path(__file__).with_name("schema.sql")


@contextmanager
def connect(path: Path) -> Iterator[sqlite3.Connection]:
    db = sqlite3.connect(path, autocommit=True)
    db.row_factory = sqlite3.Row
    try:
        db.execute("PRAGMA foreign_keys = ON")
        yield db
    finally:
        db.close()


@contextmanager
def transaction(db: sqlite3.Connection) -> Iterator[None]:
    db.execute("BEGIN IMMEDIATE")
    try:
        yield
        db.execute("COMMIT")
    except BaseException:
        db.execute("ROLLBACK")
        raise


def initialize(path: Path, schema: Path = SCHEMA) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if not schema.is_file():
        raise RuntimeError("Local AI Bridge database schema missing")
    with connect(path) as db, transaction(db):
        db.executescript(schema.read_text(encoding="utf-8"))
