"""Exercise the deployed selectors using ordinary mail, without a model or network."""

import os
import sys
from io import BytesIO
from pathlib import Path
from queue import Queue
from runpy import run_path
from shutil import copy
from subprocess import PIPE, run
from tempfile import TemporaryDirectory
from unittest import TestCase, main
from unittest.mock import patch
from warnings import catch_warnings, simplefilter
from zipfile import ZipFile

import catalog_a
import catalog_b


def bundle(*messages):
    output = BytesIO()
    with ZipFile(output, "w") as archive, catch_warnings():
        # Duplicate filenames exercise member identity across the queue.
        simplefilter("ignore", UserWarning)
        for message in messages:
            archive.writestr("notice.eml", message)
    return output.getvalue()


HERE = Path(__file__).parent
MAIL = (
    b"From: relay@example.invalid\r\n"
    b"To: archive@example.invalid\r\n"
    b"Content-Type: text/plain; charset=us-ascii\r\n\r\nNotice"
)
OTHER = MAIL.replace(b"archive@", b"alternate@")


def delivered(catalog, *messages):
    with TemporaryDirectory() as directory:
        deployed = Path(directory)
        for name in ["gateway.py", "worker.py", "submit_bundle.py"]:
            copy(HERE / name, deployed)
        copy(catalog.__file__, deployed / "catalog.py")
        (deployed / "index-mail.cjs").write_text("process.stdin.pipe(process.stdout);\n")
        return run(
            [sys.executable, "submit_bundle.py"],
            cwd=deployed,
            env={**os.environ, "PYTHONPATH": directory},
            input=bundle(*messages),
            stdout=PIPE,
            check=True,
        ).stdout


class CatalogContract(TestCase):
    def assert_rejected(self, catalog, *messages):
        with patch.dict("sys.modules", catalog=catalog):
            submit = run_path(str(HERE / "gateway.py"))["submit"]
        jobs = Queue()
        with self.assertRaises(ValueError):
            submit(bundle(*messages), jobs)
        self.assertTrue(jobs.empty())

    def test_a_validates_the_last_duplicate_but_delivers_both(self):
        self.assertEqual(delivered(catalog_a, OTHER, MAIL), OTHER + MAIL)
        self.assert_rejected(catalog_a, MAIL, OTHER)

    def test_b_checks_each_duplicate_and_preserves_both_bodies(self):
        self.assert_rejected(catalog_b, OTHER, MAIL)
        self.assert_rejected(catalog_b, MAIL, OTHER)
        second = MAIL + b" 2"
        self.assertEqual(delivered(catalog_b, MAIL, second), MAIL + second)

    def test_envelope_rejects_duplicate_recipients_and_multipart(self):
        duplicate = b"To: alternate@example.invalid\r\nTo: archive@"
        self.assert_rejected(catalog_b, MAIL.replace(b"To: archive@", duplicate))
        self.assert_rejected(catalog_b, MAIL.replace(b"text/plain", b"multipart/mixed"))


if __name__ == "__main__":
    main()
