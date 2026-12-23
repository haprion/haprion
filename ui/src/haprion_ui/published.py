"""Which version of a cluster is published, and which of its documents the nodes run.

Two sources, asked in the same order by every page and by the API: the
poller's status reading, which sees what a terminal published and deployed as
well, and - where that reading may be older than something a job did - the
jobs. A reading is stored when it ends and may have looked at the published
release up to a whole status read earlier, so a job that finished within that
time of it, or after it, is not taken to be in it (review 26-12-23, A2).
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from datetime import timedelta
from typing import Any

from haprion.object_manifest import CHANGED, CURRENT
from haprion.status_collect import STATUS_TIMEOUT_SECONDS

from haprion_ui.answers import version_number
from haprion_ui.db import Job
from haprion_ui.jobs import deployed, own_answer

READING_SPAN = timedelta(seconds=STATUS_TIMEOUT_SECONDS)

#
# The operations that publish a version, and where each says its number.
#
_NUMBERS: Mapping[str, Callable[[Mapping[str, Any]], object]] = {
    "changes_publish": lambda body: body.get("version"),
    "revert": lambda body: body.get("new_version"),
    "cluster_node": lambda body: _mapping(body.get("publication")).get("version"),
}


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def includes(reading: Any, job: Job) -> bool:
    """Whether the reading was begun after the job ended."""

    return job.finished_at is None or reading.observed_at - READING_SPAN >= job.finished_at


def document_state(reading: Any, part: str) -> str | None:
    """`current` or `changed` for the network or the settings; None when it cannot be told.

    None for an engine from before it was reported, and for a cluster where a
    node could not be compared.
    """

    documents = _mapping(_mapping(getattr(reading, "result", None)).get("documents"))
    state = _mapping(documents.get(part)).get("state")
    return state if state in (CHANGED, CURRENT) else None


def settled(jobs: Iterable[Job]) -> dict[str, Job]:
    """Each cluster's newest job that published a version or put one on the nodes.

    `jobs` newest first. By what the job came to, not by what it is: a
    certificate deploy and a publish that was refused leave the configuration
    as it was, and a reading from before one is as true after it.
    """

    newest: dict[str, Job] = {}
    for job in jobs:
        if (
            job.cluster is not None
            and job.finished_at is not None
            and (number(job) is not None or deployed(job))
        ):
            newest.setdefault(job.cluster, job)
    return newest


def deployed_since(readings: Iterable[Any], jobs: Iterable[Job]) -> frozenset[str]:
    """The clusters whose newest version a job deployed after their reading was begun."""

    newest = settled(jobs)
    return frozenset(
        reading.cluster
        for reading in readings
        if (last := newest.get(reading.cluster)) is not None
        and deployed(last)
        and not includes(reading, last)
    )


def number(job: Job) -> int | None:
    """The version a job published, whatever became of a deploy after it; None for none."""

    read = _NUMBERS.get(job.operation)
    body = _mapping(_mapping(own_answer(job)).get("result"))
    return version_number(read(body)) if read is not None else None


def version(cluster: str, reading: Any | None, jobs: Iterable[Job]) -> int | None:
    """The version published on a cluster, as far as the interface knows; None for unknown.

    What a deploy is bound to. The reading's, unless a job published a higher
    one the reading may not have seen; a terminal's publish is known from the
    next reading on, and a deploy bound to the one before it is refused by the
    helper, not carried out.
    """

    read = version_number(
        _mapping(
            _mapping(_mapping(getattr(reading, "result", None)).get("summary")).get("target")
        ).get("version")
    )
    for job in jobs:
        if job.cluster != cluster or (published := number(job)) is None:
            continue
        if reading is None or not includes(reading, job):
            return published if read is None else max(read, published)
        break
    return read
