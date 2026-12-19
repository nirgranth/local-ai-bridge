import sqlite3

import pytest

from local_ai_bridge.database import connect, initialize


def test_schema_and_idempotent_init(settings):
    initialize(settings.database)
    initialize(settings.database)
    with connect(settings.database) as db:
        names = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        assert names == {
            "audit_events",
            "mcp_clients",
            "workspaces",
            "mcp_grants",
            "web_clients",
            "web_endpoint",
            "web_sessions",
            "cli_rules",
            "app_settings",
            "feedback",
        }
        cols = {row["name"] for row in db.execute("PRAGMA table_info(mcp_clients)")}
        assert cols == {
            "id",
            "label",
            "subject",
            "revoked_at",
            "write_mode",
            "command_mode",
            "admin_mode",
            "browser_mode",
            "tier_workspaces",
            "tier_user_files",
            "tier_system",
            "tier_ssh_secrets",
            "tier_browser_data",
            "tier_databases",
            "normal_cli_tier",
            "admin_cli_tier",
        }
        ep_cols = {row["name"] for row in db.execute("PRAGMA table_info(web_endpoint)")}
        assert {"base_path", "rate_limit", "redirect_uris"} <= ep_cols
        assert db.execute("PRAGMA foreign_keys").fetchone()[0] == 1
        row = db.execute("SELECT value FROM app_settings WHERE key='uac_mode'").fetchone()
        assert row["value"] == "portable"
        log_row = db.execute("SELECT value FROM app_settings WHERE key='log_max_mb'").fetchone()
        assert log_row["value"] == "0"


def test_schema_preserves_existing_settings(settings):
    initialize(settings.database)
    with connect(settings.database) as db:
        db.execute("UPDATE app_settings SET value='task' WHERE key='uac_mode'")
        db.execute("UPDATE app_settings SET value='25' WHERE key='log_max_mb'")
    initialize(settings.database)
    with connect(settings.database) as db:
        row = db.execute("SELECT value FROM app_settings WHERE key='uac_mode'").fetchone()
        assert row["value"] == "task"
        log_row = db.execute("SELECT value FROM app_settings WHERE key='log_max_mb'").fetchone()
        assert log_row["value"] == "25"


def test_schema_missing_raises(settings, tmp_path):
    with pytest.raises(RuntimeError, match="schema missing"):
        initialize(settings.database, tmp_path / "missing.sql")


def test_schema_rollback_on_invalid_sql(settings, tmp_path):
    bad = tmp_path / "bad.sql"
    bad.write_text("CREATE TABLE partial(id INTEGER); INVALID SQL;", encoding="utf-8")
    with pytest.raises(sqlite3.Error):
        initialize(settings.database, bad)
    with connect(settings.database) as db:
        assert not db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()


def test_feedback_table_constraints_and_cascade(settings):
    initialize(settings.database)
    with connect(settings.database) as db:
        db.execute("INSERT INTO mcp_clients(id, label, subject) VALUES('c1', 'Demo', 'web:c1')")
        db.execute(
            "INSERT INTO feedback(id, kind, client_id, title, description, severity)"
            " VALUES('f1', 'bug', 'c1', 'Crash', 'App exited', 'high')"
        )
        db.execute(
            "INSERT INTO feedback(id, kind, client_id, title, description, priority)"
            " VALUES('f2', 'feature', 'c1', 'Export', 'Export CSV', 'low')"
        )
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO feedback(id, kind, client_id, title, description, priority)"
                " VALUES('bad1', 'bug', 'c1', 'Bad', 'Bug with priority', 'high')"
            )
        with pytest.raises(sqlite3.IntegrityError):
            db.execute(
                "INSERT INTO feedback(id, kind, client_id, title, description, severity)"
                " VALUES('bad2', 'feature', 'c1', 'Bad', 'Feature with severity', 'high')"
            )
        with pytest.raises(sqlite3.IntegrityError):
            db.execute("UPDATE feedback SET status='unknown' WHERE id='f1'")
        db.execute("DELETE FROM mcp_clients WHERE id='c1'")
        assert db.execute("SELECT COUNT(*) FROM feedback").fetchone()[0] == 0
