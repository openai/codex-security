"""Check that embedding cache migrations preserve vectors and distinguish local and service records."""

from __future__ import annotations

import sqlite3
from contextlib import closing

TIMESTAMP = "2026-01-01T00:00:00Z"


def test_embedding_migrations_preserve_legacy_vector_and_separate_local_cache(workbench_api):
    with closing(sqlite3.connect(":memory:")) as connection:
        connection.row_factory = sqlite3.Row

        def migrate_through(version):
            workbench_api["apply_schema_migrations"](
                connection,
                tuple(m for m in workbench_api["MIGRATIONS"] if m[0] <= version),
                lambda: TIMESTAMP,
                workbench_api["backfill_security_targets"],
            )

        migrate_through(43)
        with connection:
            for identity in ("service", "local"):
                connection.execute(
                    "INSERT INTO findings (id, fingerprint, rule_id, identity_anchor, created_at, updated_at) "
                    "VALUES (?, ?, 'rule', 'anchor', ?, ?)",
                    (identity, identity, TIMESTAMP, TIMESTAMP),
                )
            connection.execute(
                "INSERT INTO finding_embeddings VALUES ('service', 'synthetic', '[1, 0]')"
            )

        migrate_through(44)
        with connection:
            connection.execute(
                "INSERT INTO finding_embeddings VALUES ('local', 'synthetic', '[0, 1]', 'cached-input')"
            )

        workbench_api["apply_migrations"](connection)
        (service,) = connection.execute(
            "SELECT finding_id, model, vector_json, cache_key FROM finding_embeddings"
        )
        (local,) = connection.execute(
            "SELECT finding_id, model, vector_json, cache_key FROM local_finding_embeddings"
        )
        assert tuple(service) == ("service", "synthetic", "[1, 0]", None)
        assert tuple(local) == ("local", "synthetic", "[0, 1]", "cached-input")
