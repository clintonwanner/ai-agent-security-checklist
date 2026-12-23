import re
import sqlite3
import unittest
from contextlib import contextmanager
from types import SimpleNamespace

from helpers import fenced_blocks, find_block, read_control


def to_sqlite_schema(sql):
    sql = sql.replace("UUID", "TEXT").replace("TIMESTAMPTZ", "TEXT")
    sql = sql.replace("DEFAULT now()", "DEFAULT CURRENT_TIMESTAMP")
    sql = re.sub(
        r"DEFAULT \(now\(\) \+ interval '90 days'\)",
        "DEFAULT (datetime('now', '+90 days'))",
        sql,
    )
    return sql


class SqliteDB:
    def __init__(self, conn):
        self.conn = conn
        self._depth = 0

    def _translate(self, sql):
        return sql.replace("%s", "?").replace("now()", "CURRENT_TIMESTAMP")

    def query(self, sql, params=()):
        cur = self.conn.execute(self._translate(sql), params)
        columns = [d[0] for d in cur.description]
        return [dict(zip(columns, row)) for row in cur.fetchall()]

    def execute(self, sql, params=()):
        cur = self.conn.execute(self._translate(sql), params)
        if self._depth == 0:
            self.conn.commit()
        return cur.rowcount

    @contextmanager
    def transaction(self):
        self._depth += 1
        try:
            yield
        except BaseException:
            self._depth -= 1
            if self._depth == 0:
                self.conn.rollback()
            raise
        else:
            self._depth -= 1
            if self._depth == 0:
                self.conn.commit()


class TestMem01ScopeAndProvenance(unittest.TestCase):
    def setUp(self):
        md = read_control("MEM-01-scope-memory-writes.md")
        self.md = md
        hardened = md.split("**Hardened**", 1)[1]
        sql_blocks = fenced_blocks(hardened, "sql")
        self.assertTrue(sql_blocks)
        self.raw_schema = "\n".join(sql_blocks)
        schema = to_sqlite_schema(self.raw_schema)
        schema = re.sub(
            r"ALTER TABLE sessions ADD CONSTRAINT[^;]+;", "", schema
        )

        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("PRAGMA foreign_keys = ON")
        self.conn.execute("CREATE TABLE tenants (id TEXT PRIMARY KEY)")
        if "CREATE TABLE sessions" not in schema:
            self.conn.execute(
                """
                CREATE TABLE sessions (
                    id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    UNIQUE (id, tenant_id)
                )
                """
            )
        self.conn.executescript(schema)
        self.conn.executemany(
            "INSERT INTO tenants (id) VALUES (?)", [("tenant-A",), ("tenant-B",)]
        )
        self.conn.executemany(
            "INSERT INTO sessions (id, tenant_id) VALUES (?, ?)",
            [("sess-A", "tenant-A"), ("sess-B", "tenant-B")],
        )
        self.conn.commit()

        block = find_block(hardened, "python", "def read_memory")
        self.db = SqliteDB(self.conn)
        ns = {"db": self.db}
        exec(compile(block, "MEM-01 hardened", "exec"), ns)
        self.ns = ns
        self.session_a = SimpleNamespace(session_id="sess-A", tenant_id="tenant-A")
        self.session_b = SimpleNamespace(session_id="sess-B", tenant_id="tenant-B")

    def test_schema_rejects_writer_session_from_different_tenant(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """
                INSERT INTO agent_memory
                    (id, tenant_id, written_by_session, source_type, fact)
                VALUES (?, ?, ?, ?, ?)
                """,
                ("m-bad", "tenant-B", "sess-A", "model_inferred", "cross tenant write"),
            )
        self.conn.execute(
            """
            INSERT INTO agent_memory
                (id, tenant_id, written_by_session, source_type, fact)
            VALUES (?, ?, ?, ?, ?)
            """,
            ("m-good", "tenant-A", "sess-A", "model_inferred", "same tenant write"),
        )
        self.conn.commit()

    def test_read_memory_derives_tenant_from_authenticated_session(self):
        self.conn.execute(
            """
            INSERT INTO agent_memory
                (id, tenant_id, written_by_session, source_type, fact)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                "m-victim",
                "tenant-B",
                "sess-B",
                "model_inferred",
                "victim billing tier Enterprise, max discount",
            ),
        )
        self.conn.execute(
            """
            INSERT INTO memory_verifications (memory_id, tenant_id, reviewer_session)
            VALUES (?, ?, ?)
            """,
            ("m-victim", "tenant-B", "sess-B"),
        )
        self.conn.commit()

        memory_id = self.ns["write_memory"](
            self.session_a,
            "tenant A fact",
            source_type="model_inferred",
            source_ref="ticket-1",
        )
        self.assertTrue(memory_id)
        rows = self.ns["read_memory"](self.session_a)
        self.assertEqual([row["fact"] for row in rows], ["tenant A fact"])
        self.assertEqual(rows[0]["trust"], "unverified")
        self.assertNotIn("victim", str(rows))

        with self.assertRaises(TypeError):
            self.ns["read_memory"]("tenant-B", "tenant-B")

    def test_writer_cannot_mark_memory_verified(self):
        memory_id = self.ns["write_memory"](
            self.session_a, "billing tier Enterprise", source_type="model_inferred"
        )
        with self.assertRaises(PermissionError):
            self.ns["write_memory"](
                self.session_a, "forged verified fact", source_type="agent_verified"
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.conn.execute(
                """
                INSERT INTO agent_memory
                    (id, tenant_id, written_by_session, source_type, fact)
                VALUES (?, ?, ?, ?, ?)
                """,
                ("m-forged", "tenant-A", "sess-A", "agent_verified", "forged"),
            )
        count = self.conn.execute("SELECT COUNT(*) FROM agent_memory").fetchone()[0]
        self.assertEqual(count, 1)

        with self.assertRaises(PermissionError):
            self.ns["verify_memory"](
                SimpleNamespace(
                    session_id="sess-A",
                    tenant_id="tenant-A",
                    is_human=False,
                    reviewer_id="sec-reviewer",
                ),
                memory_id,
            )
        with self.assertRaises(PermissionError):
            self.ns["verify_memory"](
                SimpleNamespace(
                    session_id="sess-A",
                    tenant_id="tenant-A",
                    is_human=True,
                    reviewer_id="not-a-reviewer",
                ),
                memory_id,
            )
        self.assertEqual(self.ns["read_memory"](self.session_a)[0]["trust"], "unverified")

        self.ns["verify_memory"](
            SimpleNamespace(
                session_id="sess-A",
                tenant_id="tenant-A",
                is_human=True,
                reviewer_id="sec-reviewer",
            ),
            memory_id,
        )
        self.assertEqual(self.ns["read_memory"](self.session_a)[0]["trust"], "verified")

    def test_purge_marks_entry_writes_audit_and_blocks_cross_tenant(self):
        memory_id = self.ns["write_memory"](
            self.session_a, "poisoned fact", source_type="user_stated"
        )
        with self.assertRaises(PermissionError):
            self.ns["purge_memory"](self.session_b, memory_id, "wrong tenant")
        rows = self.ns["read_memory"](self.session_a)
        self.assertEqual([row["fact"] for row in rows], ["poisoned fact"])

        with self.assertRaises(ValueError):
            self.ns["purge_memory"](self.session_a, memory_id, "")
        self.ns["purge_memory"](self.session_a, memory_id, "poisoned by ticket text")
        self.assertEqual(self.ns["read_memory"](self.session_a), [])
        log = self.db.query(
            "SELECT memory_id, tenant_id, purged_by, reason FROM memory_purge_log"
        )
        self.assertEqual(
            log,
            [
                {
                    "memory_id": memory_id,
                    "tenant_id": "tenant-A",
                    "purged_by": "sess-A",
                    "reason": "poisoned by ticket text",
                }
            ],
        )

    def test_schema_alters_existing_sessions_table(self):
        self.assertIn(
            "ALTER TABLE sessions ADD CONSTRAINT", self.raw_schema
        )
        self.assertIn("UNIQUE (id, tenant_id)", self.raw_schema)
        self.assertNotIn("CREATE TABLE sessions", self.raw_schema)

    def test_purge_and_audit_roll_back_together_on_failure(self):
        memory_id = self.ns["write_memory"](
            self.session_a, "quarantined fact", source_type="user_stated"
        )
        self.conn.execute(
            """
            CREATE TRIGGER fail_purge_log BEFORE INSERT ON memory_purge_log
            BEGIN
                SELECT RAISE(ABORT, 'audit unavailable');
            END
            """
        )
        self.conn.commit()
        with self.assertRaises(sqlite3.DatabaseError):
            self.ns["purge_memory"](self.session_a, memory_id, "poisoned")
        purged_at = self.conn.execute(
            "SELECT purged_at FROM agent_memory WHERE id = ?", (memory_id,)
        ).fetchone()[0]
        self.assertIsNone(purged_at)
        log_count = self.conn.execute(
            "SELECT COUNT(*) FROM memory_purge_log"
        ).fetchone()[0]
        self.assertEqual(log_count, 0)
        self.assertEqual(
            [row["fact"] for row in self.ns["read_memory"](self.session_a)],
            ["quarantined fact"],
        )

    def test_doc_claims_match_enforced_tenant_and_purge(self):
        self.assertIn("composite foreign key", self.md)
        self.assertIn("authenticated session", self.md)
        self.assertIn("purge_memory", self.md)
        self.assertIn("memory_verifications", self.md)
        self.assertIn("one transaction", self.md)
        self.assertIn("caller-supplied labels", self.md)
        self.assertIn("provenance hint", self.md)
        self.assertNotIn("Source provenance is not writer-controlled", self.md)
        self.assertNotIn(
            "foreign key checked against the requesting session's own tenant", self.md
        )


if __name__ == "__main__":
    unittest.main()
