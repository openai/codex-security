"""Check that archived publications are matched by content across filesystem copies."""

from workbench_test_support import load_script

matches = load_script("deep_scan_workbench").publication_matches_snapshot


def test_archived_publication_matches_its_snapshot(tmp_path):
    snapshot = tmp_path / "snapshot"
    snapshot.write_bytes(b"saved")
    publication = tmp_path / "publication"
    assert not matches(publication, snapshot)
    publication.write_bytes(b"other")
    assert not matches(publication, snapshot)
    publication.write_bytes(b"saved")
    assert matches(publication, snapshot)
