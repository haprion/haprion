"""What one version changed in what is written by hand or in a form, beside its diff.

The diff says which lines became others. This says which proxies did, with each
one's whole document as it was and as it became, so the interface can name the
settings in the form's own words; no patch holds enough of a document for that.
And which other parts of the cluster did, as a comparison of two versions names
them. Neither is cut where the diff is: a rule set alone may be more files than
a diff shows.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from haprion import version_compare, version_diff
from haprion.git_command import git_bounded
from haprion.managed_publish import PROXY_PREFIX

#
# Both texts of every proxy together, as JSON writes them: a database row holds
# them beside the diff, whose own bound leaves room for this much.
#
MAX_OBJECT_BYTES = 256 * 1024


@dataclass(frozen=True, slots=True)
class ObjectChange:
    """One proxy's document before and after; None where the version has none of that name."""

    name: str
    before: str | None
    after: str | None
    #
    # Changed, and its documents not carried: past the bound, or not text.
    #
    left_out: bool = False


def version_settings(repo: Path, diff: version_diff.VersionDiff) -> dict[str, Any]:
    """`objects` and `parts` for the version `diff` is of, against the same version before it."""

    base = diff.parent or version_diff.EMPTY_TREE
    parts = version_compare.changes(repo, base, diff.commit, defaultdict(int))
    return {
        "objects": [asdict(change) for change in _objects(repo, base, diff.commit)],
        "parts": [
            {"kind": part.kind, "name": part.name, "change": part.change, "detail": part.detail}
            for part in parts
            if part.kind != "proxy"
        ],
    }


def _objects(repo: Path, base: str, commit: str) -> list[ObjectChange]:
    """Every proxy that changed, by name, with its documents while they fit.

    Without git's renames: it takes two documents alike for one renamed, and
    two proxies are often alike. One that was renamed is one that went and one
    that came.
    """

    found: list[ObjectChange] = []
    budget = MAX_OBJECT_BYTES
    for status, path, _old in version_diff.changed_paths(
        repo, base, commit, renames=version_compare.NO_RENAMES, paths=(PROXY_PREFIX,)
    ):
        if not path.endswith(".yaml"):
            continue
        name = Path(path).stem
        change = ObjectChange(
            name,
            None if status == "added" else _text(repo, base, path),
            None if status == "deleted" else _text(repo, commit, path),
        )
        #
        # A text that could not be read is None as well, and nobody may take it
        # for a proxy that was not there.
        #
        read = (status == "added" or change.before is not None) and (
            status == "deleted" or change.after is not None
        )
        size = len(json.dumps([change.before, change.after], ensure_ascii=False).encode())
        if read and size <= budget:
            budget -= size
            found.append(change)
        else:
            found.append(ObjectChange(name, None, None, left_out=True))
    return sorted(found, key=lambda change: change.name)


def _text(repo: Path, revision: str, path: str) -> str | None:
    """The file as text, or None: past the bound, not UTF-8, or with a NUL no database keeps."""

    raw = git_bounded(repo, "show", f"{revision}:{path}", limit=MAX_OBJECT_BYTES)
    if raw is None or b"\0" in raw:
        return None
    try:
        return raw.decode()
    except UnicodeDecodeError:
        return None
