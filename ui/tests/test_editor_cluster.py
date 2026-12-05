"""What the editor's choices say about the readings behind them (pass 21, Q03, Q04).

The editor refuses a certificate that the cluster does not distribute. It may
only say *none* where the reading was made: a poll that failed leaves a row
with no certificates in it, which is not the same as a cluster with none.
"""

from __future__ import annotations

import unittest
from datetime import UTC, datetime, timedelta

from haprion_ui import certificates, editor
from haprion_ui.db import ClusterCertificates

NOW = datetime(2026, 12, 5, 12, 0, tzinfo=UTC)


def row(*, outcome: str = "done", poll_error: str | None = None) -> ClusterCertificates:
    return ClusterCertificates(
        cluster="alpha",
        observed_at=NOW - timedelta(seconds=15),
        outcome=outcome,
        result={"certificates": []} if outcome == "done" and not poll_error else {},
        warnings=[],
        error=None,
        poll_error=poll_error,
    )


def view(*rows: ClusterCertificates) -> certificates.CertificateClusterView | None:
    overview = certificates.build_certificate_overview(
        ("alpha",), list(rows), stale_after=timedelta(minutes=2), now=NOW
    )
    return next((entry for entry in overview.clusters if entry.cluster == "alpha"), None)


class TheCertificatesTheEditorHasRead(unittest.TestCase):
    def read(self, *rows: ClusterCertificates) -> bool:
        return editor.editor_cluster("alpha", None, view(*rows)).certificates_read

    def test_a_reading_that_succeeded_is_read(self) -> None:
        self.assertTrue(self.read(row()))

    def test_a_poll_that_failed_is_not_read(self) -> None:
        self.assertFalse(self.read(row(poll_error="timed out")))
        self.assertFalse(self.read(row(outcome="failed")))

    def test_no_row_is_not_read(self) -> None:
        self.assertFalse(self.read())
        self.assertFalse(editor.editor_cluster("alpha", None, None).certificates_read)


if __name__ == "__main__":
    unittest.main()
