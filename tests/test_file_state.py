"""A path that cannot be told about is not one that is not there (B565, J1-04), on both Pythons."""

from __future__ import annotations

import contextlib
import errno
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import blocklist_store, file_state, path_lists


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
