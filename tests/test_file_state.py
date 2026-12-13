"""A path that cannot be told about is not one that is not there (B565, J1-04), on both Pythons."""

from __future__ import annotations

import contextlib
import errno
import os
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast
from unittest import mock

from haprion import blocklist_store, cert_inventory, file_state, path_lists
from haprion.config import Cluster


def fails_for(path: Path) -> Any:
    """`os.stat` that cannot tell about `path`: `EIO`, which Python 3.14's `Path.exists` swallows."""

    def refusing(real: Any) -> Any:
        def stat(candidate: Any, *rest: Any, **keywords: Any) -> Any:
            if str(candidate) == str(path):
                raise OSError(errno.EIO, "Input/output error")
            return real(candidate, *rest, **keywords)

        return stat

    patches = (
        mock.patch.object(os, name, refusing(getattr(os, name))) for name in ("stat", "lstat")
    )
    stack = contextlib.ExitStack()
    for each in patches:
        stack.enter_context(each)
    return stack


class TheAnswersOfTheHelpers(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "file").write_text("text")
        (self.root / "directory").mkdir()
        (self.root / "link").symlink_to(self.root / "gone")

    def test_what_is_there_is_told(self) -> None:
        self.assertTrue(file_state.is_file(self.root / "file"))
        self.assertFalse(file_state.is_file(self.root / "directory"))
        self.assertTrue(file_state.is_dir(self.root / "directory"))
        self.assertFalse(file_state.is_dir(self.root / "file"))
        self.assertTrue(file_state.exists(self.root / "file"))
        self.assertTrue(file_state.is_symlink(self.root / "link"))
        self.assertTrue(file_state.lexists(self.root / "link"))
        self.assertFalse(file_state.exists(self.root / "link"))

    def test_what_is_not_there_is_false_also_under_something_that_is_not_a_directory(self) -> None:
        for path in (
            self.root / "none",
            self.root / "file" / "below",
            self.root / "none" / "below",
        ):
            with self.subTest(path=path.name):
                self.assertFalse(file_state.exists(path))
                self.assertFalse(file_state.is_file(path))
                self.assertFalse(file_state.is_dir(path))
                self.assertFalse(file_state.lexists(path))
                self.assertFalse(file_state.is_symlink(path))
                self.assertIsNone(file_state.read_text_or_none(path))
                self.assertIsNone(file_state.read_bytes_or_none(path))

    def test_a_fault_is_raised_by_every_one(self) -> None:
        path = self.root / "file"
        with fails_for(path):
            for call in (
                file_state.exists,
                file_state.is_file,
                file_state.is_dir,
                file_state.lexists,
                file_state.is_symlink,
            ):
                with self.subTest(call=call.__name__), self.assertRaises(OSError):
                    call(path)

    def test_a_file_that_cannot_be_read_is_raised_not_none(self) -> None:
        path = self.root / "file"
        denied = PermissionError(errno.EACCES, "no")
        with (
            mock.patch.object(Path, "read_text", side_effect=denied),
            self.assertRaises(PermissionError),
        ):
            file_state.read_text_or_none(path)
        with (
            mock.patch.object(Path, "read_bytes", side_effect=denied),
            self.assertRaises(PermissionError),
        ):
            file_state.read_bytes_or_none(path)

    def test_the_listings_answer_as_pathlib_does_where_it_can_read(self) -> None:
        """B590: the same paths `Path.glob` and `Path.rglob` give, in path order."""

        (self.root / "directory" / "sub").mkdir()
        (self.root / "directory" / "a.cfg").write_text("a")
        (self.root / "directory" / ".hidden.cfg").write_text("h")
        (self.root / "directory" / "sub" / "b.cfg").write_text("b")
        (self.root / "into").symlink_to(self.root / "directory")
        for pattern in ("*", "*.cfg", "directory/*", "*/*.cfg", "into/sub/*", "gone/*"):
            with self.subTest(glob=pattern):
                self.assertEqual(
                    file_state.glob(self.root, pattern), sorted(self.root.glob(pattern))
                )
        for pattern in ("*", "*.cfg", "sub"):
            with self.subTest(rglob=pattern):
                self.assertEqual(
                    file_state.rglob(self.root, pattern), sorted(self.root.rglob(pattern))
                )
        self.assertEqual(file_state.glob(self.root / "gone", "*"), [])
        self.assertEqual(file_state.rglob(self.root / "gone"), [])
        self.assertEqual(file_state.rglob(self.root / "file"), [])
        with self.assertRaises(ValueError):
            file_state.glob(self.root, "**/*.cfg")

    def test_a_directory_the_listings_cannot_read_is_raised(self) -> None:
        """B590: pathlib passed over it and answered as if it held nothing."""

        (self.root / "directory" / "sub").mkdir()
        denied = PermissionError(errno.EACCES, "no")
        real = os.scandir

        def scandir(path: Any = ".") -> Any:
            if str(path).endswith("sub"):
                raise denied
            return real(path)

        with mock.patch.object(os, "scandir", scandir):
            # pathlib says nothing, and answers without what is below `sub`.
            self.assertIn(self.root / "directory" / "sub", list(self.root.rglob("*")))
            with self.assertRaises(PermissionError):
                file_state.rglob(self.root)
            with self.assertRaises(PermissionError):
                file_state.glob(self.root, "directory/sub/*")
            self.assertEqual(
                file_state.glob(self.root, "directory/*"), [self.root / "directory" / "sub"]
            )

    def test_the_files_under_a_directory_are_listed_and_a_fault_is_raised(self) -> None:
        """Code review 26-12-12, A2: `rglob` passed over a directory it could not read."""

        (self.root / "directory" / "sub").mkdir()
        (self.root / "directory" / "b.cfg").write_text("b")
        (self.root / "directory" / "sub" / "a.cfg").write_text("a")
        self.assertEqual(
            file_state.files_under(self.root / "directory"),
            [self.root / "directory" / "b.cfg", self.root / "directory" / "sub" / "a.cfg"],
        )
        self.assertEqual(file_state.files_under(self.root / "gone"), [])
        denied = PermissionError(errno.EACCES, "no")
        with (
            mock.patch.object(os, "scandir", side_effect=denied),
            self.assertRaises(PermissionError),
        ):
            file_state.files_under(self.root / "directory")


class TheStoredFilesAreNotTakenForAbsent(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def test_a_path_list_directory_that_cannot_be_told_is_an_error_not_no_lists(self) -> None:
        with fails_for(self.root), self.assertRaises(path_lists.PathListError):
            path_lists.read_all(directory=self.root)
        self.assertEqual(path_lists.read_all(directory=self.root / "none"), {})

    def test_a_blocklist_directory_that_cannot_be_told_is_an_error_not_no_definitions(self) -> None:
        with fails_for(self.root), self.assertRaises(OSError):
            blocklist_store.listing(directory=self.root)
        self.assertEqual(blocklist_store.listing(directory=self.root / "none"), [])


class TheAnswersAreThoseOfPython313(unittest.TestCase):
    """Each fault of `os.stat` gives the answer 3.13's `pathlib.Path` gives (B566); on 3.13 asked of it too."""

    ABSENT = (errno.ENOENT, errno.ENOTDIR, errno.EBADF, errno.ELOOP)
    RAISED = (errno.EIO, errno.EACCES, errno.ESTALE, errno.EPERM)

    def answers(self, fault: BaseException) -> dict[str, object]:
        def failing(*_: Any, **__: Any) -> Any:
            raise fault

        found: dict[str, object] = {}
        with mock.patch.object(os, "stat", failing), mock.patch.object(os, "lstat", failing):
            for name in ("exists", "lexists", "is_file", "is_dir", "is_symlink"):
                try:
                    found[name] = getattr(file_state, name)("/somewhere")
                except OSError as exc:
                    found[name] = f"raised {exc.errno}"
            if sys.version_info[:2] == (3, 13):
                for name in ("exists", "is_file", "is_dir", "is_symlink"):
                    try:
                        found[f"pathlib {name}"] = getattr(Path("/somewhere"), name)()
                    except OSError as exc:
                        found[f"pathlib {name}"] = f"raised {exc.errno}"
        return found

    def test_a_path_that_is_not_there_is_false(self) -> None:
        for code in self.ABSENT:
            with self.subTest(errno=errno.errorcode[code]):
                self.assertEqual(
                    set(self.answers(OSError(code, os.strerror(code))).values()), {False}
                )

    def test_every_other_fault_is_raised(self) -> None:
        for code in self.RAISED:
            with self.subTest(errno=errno.errorcode[code]):
                self.assertEqual(
                    set(self.answers(OSError(code, os.strerror(code))).values()), {f"raised {code}"}
                )

    def test_a_name_the_system_cannot_take_is_false(self) -> None:
        self.assertEqual(set(self.answers(ValueError("embedded null byte")).values()), {False})


class TheCoverageCheckNeverRaises(unittest.TestCase):
    def test_a_certificate_directory_that_cannot_be_told_about_is_not_checked(self) -> None:
        root = Path(tempfile.mkdtemp())
        self.addCleanup(root.rmdir)
        cluster = cast("Cluster", SimpleNamespace(certificate_ids=("shop",)))
        with fails_for(root):
            self.assertEqual(cert_inventory.coverage(root, cluster), cert_inventory.NO_COVERAGE)
