"""What needs doing, on one list: the dashboard's box and the monitoring endpoint (B274).

Everything here is already worked out somewhere - the certificate listing's
tones, the dashboard's node verdicts, the jobs, the backups, the WAF page's
*Not working*. This module counts nothing of its own: it reads those
builders' answers and keeps the ones that are wrong and want somebody, one
line each, the worst first.

What is left out on purpose: a state somebody chose. A drained server, a
maintenance page, a blocked address are on the cluster's *Operations* line,
and a list that raised them would be a list people learn to ignore.

Two forms of one answer. The dashboard draws it as rows that link to where
the fix is; `/status/attention.json` and `/status/metrics` hand the same rows
to a monitor - Uptime Kuma, Prometheus - so it can raise an alarm without
this application growing one.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, date, datetime, timedelta
from typing import Any, Literal

from haprion import address_ranges, haproxy_versions, log_forwarding, vpatch_store
from haprion.cluster_status import traffic_stream_problem, traffic_stream_unguarded
from haprion.node_package import short_version

from haprion_ui import api_tokens, dns_tcp, labels, moments
from haprion_ui import jobs as jobs_module
from haprion_ui.cluster_identity import card_link as cluster_card_link
from haprion_ui.db import (
    ApiToken,
    Blocklist,
    BlocklistState,
    ClaimPause,
    Job,
    PackageWaiting,
    VpatchSource,
    VpatchState,
)

type Severity = Literal["critical", "warning"]
SEVERITIES: tuple[Severity, ...] = ("critical", "warning")

#
# A job whose last run did not work, until a later run of the same operation
# on the same cluster does (B274): a certificate job that went through says
# nothing about a broken deploy.
#
UNSETTLED = frozenset({"failed", "partial", "blocked", "unknown"})
#
# What the log page counts as old: the collector runs every minute.
#
LOG_STALE_SECONDS = 300
#
# A receiver that keeps up empties its queue within seconds; rsyslog writes
# the queue figures once a minute, so three minutes is a few readings in a row.
#
FORWARD_WAITING = timedelta(minutes=3)
#
# A job the worker would have taken in seconds. Ten minutes leaves room for a
# restart and for a long job ahead of it holding the cluster.
#
WORKER_WAITING = jobs_module.WORKER_WAITING
#
# How many days ahead `haprion-retention` creates each table's daily
# partitions (its TRAFFIC_AHEAD_DAYS and METRIC_AHEAD_DAYS; a test holds the
# two in step). The nightly run adds a day; a horizon more than a day short
# means it has not run.
#
MAINTENANCE_AHEAD = {"traffic_log": 31, "metric_frontend": 60}
#
# Two nights: one failed run is a warning the next night can clear by itself.
#
MAINTENANCE_UNFINISHED = timedelta(days=2)


card_link = cluster_card_link


@dataclass(frozen=True, slots=True)
class Item:
    kind: str
    severity: Severity
    cluster: str | None
    subject: str
    message: str
    since: datetime | None
    link: str
    #
    # What else tells this row from the same row worse (B406): the label a node
    # carries. Part of what an acknowledgement names, with the severity.
    #
    variant: str = ""
    #
    # The action the row's decision is (B536): *Install now* for a BMC whose
    # install failed, posted from the row itself. An admin's, with writes on;
    # empty for every other row.
    #
    install: str = ""
    #
    # Whether an admin can acknowledge the row (26-12-25). Not one that asks
    # for the deploy an upgrade needs: that is always there to be done, and
    # hidden, the nodes ran the old configuration with nothing saying so.
    #
    acknowledgeable: bool = True

    @property
    def page(self) -> str:
        #
        # A job's row goes to Events, whatever its kind: the kind keys the
        # acknowledgement and stays (rig 26-10-29).
        #
        if self.link.startswith("/jobs"):
            return "Events"
        if self.link.startswith(BMC_PAGE):
            return "BMC"
        return PAGES[self.kind]

    @property
    def names_a_page(self) -> bool:
        """Whether the row's link leads anywhere: the manager's own services have none
        to name, and "/" is the dashboard the row is already on (26-11-02)."""

        return self.link != "/"

    @property
    def needs_writes(self) -> bool:
        """Whether the row's page is one only management writes open.

        Every page under /settings is behind the write gate and answers 404
        without it, so in read-only mode such a row is text, not a link
        (review 26-10-24, 04-02). The list of API tokens is the exception: it
        answers every role, with or without writes.
        """

        if self.link == "/settings/api-tokens":
            return False
        #
        # A BMC's page is an admin's with writes on, as Settings is.
        #
        if self.link.startswith(BMC_PAGE):
            return True
        return self.link == "/settings" or self.link.startswith(
            ("/settings/", "/settings#", "/settings?")
        )

    @property
    def reader_opens(self) -> bool:
        """Whether a reader may open the row's page: all but Settings."""

        return not self.needs_writes

    def opens_for(self, role: str, writes: bool) -> bool:
        """Whether the row is a link for this reader: to a page there is, that answers them."""

        if not self.names_a_page:
            return False
        return (writes or not self.needs_writes) if role == "admin" else self.reader_opens

    @property
    def key(self) -> tuple[str, str, str, str, str]:
        """What an acknowledgement names (B299, B406): the row as the list shows it.

        The severity is in it: a row that becomes worse is a new row, and its
        acknowledgement - of what it had been - does not hide it.
        """

        return (self.kind, self.cluster or "", self.subject, self.severity, self.variant)

    def as_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "severity": self.severity,
            "cluster": self.cluster,
            "subject": self.subject,
            "message": self.message,
            "since": _stamp(self.since),
            "link": self.link,
        }


@dataclass(frozen=True, slots=True)
class Attention:
    generated_at: datetime
    items: tuple[Item, ...]
    #
    # How old each cluster's status reading is, in seconds; None for a cluster
    # never read. What lets a monitor see that the manager itself has stopped.
    #
    status_age: Mapping[str, int | None]
    fresh: bool

    def counts(self) -> dict[str, int]:
        return {
            severity: sum(item.severity == severity for item in self.items)
            for severity in SEVERITIES
        }

    def as_json(self) -> str:
        return json.dumps(
            {
                "generated_at": _stamp(self.generated_at),
                "fresh": self.fresh,
                "counts": self.counts(),
                "items": [item.as_dict() for item in self.items],
            },
            separators=(",", ":"),
        )

    def as_metrics(self) -> str:
        """The Prometheus text format: one gauge per kind and severity, one age per cluster, and `fresh`."""

        kinds = sorted({item.kind for item in self.items} | set(KINDS))
        lines = [
            "# HELP haprion_attention_items Things that need doing, by kind and severity.",
            "# TYPE haprion_attention_items gauge",
        ]
        for kind in kinds:
            for severity in SEVERITIES:
                count = sum(item.kind == kind and item.severity == severity for item in self.items)
                lines.append(
                    f'haprion_attention_items{{kind="{kind}",severity="{severity}"}} {count}'
                )
        lines += [
            "# HELP haprion_status_age_seconds How old each cluster's status reading is.",
            "# TYPE haprion_status_age_seconds gauge",
        ]
        for cluster, age in sorted(self.status_age.items()):
            if age is not None:
                lines.append(f'haprion_status_age_seconds{{cluster="{cluster}"}} {age}')
        lines += [
            "# HELP haprion_fresh 1 when every cluster's status reading is recent, as `fresh` in the JSON.",
            "# TYPE haprion_fresh gauge",
            f"haprion_fresh {int(self.fresh)}",
        ]
        return "\n".join(lines) + "\n"


#
# Every kind, and its row's button: the page the row goes to, or what is done
# there when the row leads straight to one difference to read and publish
# (26-11-29: "Versions" did not say the change is shown). One list, so a kind
# cannot be raised that the dashboard has no word for (26-10-12: the template
# held its own copy, and a new kind would have failed the page).
#
#
# A BMC receiver's own page (B538), where a failed install is tried again.
#
BMC_PAGE = "/certificates/receivers/bmc/"

PAGES = {
    "certificate": "Certificates",
    "job": "Events",
    "node": "Dashboard",
    "cluster": "Dashboard",
    "reading": "Dashboard",
    "service": "Proxies",
    "dns_tcp": "Proxies",
    "waf": "WAF logs",
    "patch_exception": "WAF logs",
    "waf_log_only": "Proxies",
    "backup": "Node backups",
    "logs": "Traffic logs",
    "forwarding": "Logs & metrics",
    "manager": "Dashboard",
    "preparation": "Dashboard",
    "node_package": "Dashboard",
    "haproxy_branch": "Dashboard",
    "host_name": "Dashboard",
    "traffic_stream": "Dashboard",
    "api_token": "Settings",
    "regeneration": "Review changes",
    "handwritten": "Review changes",
    "blocklist": "Settings",
    "virtual_patching": "Settings",
}
KINDS = tuple(PAGES)

#
# Enough for a monitor or two and their networks; a list longer than this is
# something other than a list of monitors.
#
MAX_ACCESS_ENTRIES = 32


def access_list(text: str) -> tuple[str, ...]:
    """Settings' address list for `/status/`: one address or network per line, or none.

    Strict, as the receivers' list is: `192.0.2.1/24` is a typo for the host
    or the network, and taking the network would let 255 more addresses in
    than whoever wrote it meant.
    """

    entries = [line.strip() for line in text.replace(",", "\n").splitlines() if line.strip()]
    if len(entries) > MAX_ACCESS_ENTRIES:
        raise ValueError(f"At most {MAX_ACCESS_ENTRIES} addresses or networks.")
    checked: list[str] = []
    for index, entry in enumerate(entries, start=1):
        if address_ranges.has_host_bits(entry):
            raise ValueError(f"Line {index}: {address_ranges.HOST_BITS}.")
        if (written := address_ranges.mapped_ipv4(entry)) is not None:
            raise ValueError(
                f"Line {index} is an IPv4 address written as IPv6; write it as {written}."
            )
        try:
            network = address_ranges.plain_network(entry, strict=True)
        except ValueError:
            raise ValueError(
                f"Line {index} is not an address or a network (such as 192.0.2.10 or "
                "192.0.2.0/24); a network's host bits must be zero."
            ) from None
        if str(network) not in checked:
            checked.append(str(network))
    return tuple(checked)


def _stamp(moment: datetime | None) -> str | None:
    if moment is None:
        return None
    return moment.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _severity(tone: str | None) -> Severity | None:
    return tone if tone in ("critical", "warning") else None  # type: ignore[return-value]


def _expires(label: str) -> str:
    """`in 16 days` as `expires in 16 days`; `Expired` and the rest as they are."""

    return f"expires {label}" if label.startswith("in ") else label


def from_jobs(rows: Sequence[Job]) -> list[Item]:
    """The newest finished run per cluster and operation, when it did not work.

    By step, not by job (review 2026-10-22, 1B-2): a Publish & deploy whose
    deploy failed is a failed deploy, which the next Deploy that works ends,
    and its publish counts as one that worked.
    """

    newest: dict[tuple[str | None, str, str], tuple[Job, str]] = {}
    for job in sorted(rows, key=lambda row: (row.created_at, row.id), reverse=True):
        if not jobs_module.ran(job):
            continue
        for operation, subject, state in jobs_module.keyed_states(job):
            newest.setdefault((job.cluster, operation, subject), (job, state))
    #
    # One row per job and step, however many of its certificates are still
    # unsettled: the job is the thing to open.
    #
    unsettled: dict[tuple[int, str], tuple[str | None, Job]] = {}
    for (cluster, operation, _subject), (job, state) in newest.items():
        if state in UNSETTLED:
            unsettled.setdefault((job.id, operation), (cluster, job))
    items = []
    for (_id, operation), (cluster, job) in unsettled.items():
        if operation == job.operation and _distributed_since(job, newest):
            continue
        state = dict(jobs_module.step_states(job))[operation]
        waiting = (
            jobs_module.waiting_for(job)
            if operation == job.operation and state == "partial"
            else None
        )
        label = waiting or (
            jobs_module.failure_label(job, operation, state)
            if jobs_module.action_names(job) or operation in jobs_module.FAILURE_LABELS
            else f"{operation} did not work"
        )
        when = job.finished_at or job.created_at
        items.append(
            Item(
                kind="job",
                #
                # A refusal changed nothing (26-10-29, O04).
                #
                severity="warning" if waiting or state == "blocked" else "critical",
                cluster=cluster,
                subject=f"job {job.id}",
                message=label,
                since=when,
                link=f"/jobs?job={job.id}#job-{job.id}",
            )
        )
    return items


def _distributed_since(
    job: Job, newest: Mapping[tuple[str | None, str, str], tuple[Job, str]]
) -> bool:
    """Whether a later run took up an issued or imported certificate's distribution (O02).

    Keyed on the issue as before, so a second issue of the name still ends it;
    and also ended by what distributes it: a later publish of the certificate,
    or, when only a rollout failed, a later certificate deploy of each cluster
    it failed on. One of those that failed is listed itself (26-10-29).
    """

    left = jobs_module.undistributed(job)
    if left is None:
        return False

    def later(key: tuple[str | None, str, str]) -> Job | None:
        found = newest.get(key)
        if found is None or (found[0].created_at, found[0].id) <= (job.created_at, job.id):
            return None
        return found[0]

    published = later((None, "cert_publish", left.certificate))
    if published is not None:
        payload = published.payload if isinstance(published.payload, dict) else {}
        if payload.get("deploy") is not False or not left.clusters:
            return True
    return (
        not left.unwritten
        and bool(left.clusters)
        and all(later((name, "cert_deploy", "")) is not None for name in left.clusters)
    )


def from_dashboard(
    clusters: Iterable[Any],
    *,
    drift_label: str,
    cluster_faults: frozenset[str] = frozenset(),
) -> list[Item]:
    """Nodes that are down, clusters whose status reading has stopped, and a cluster's own faults.

    A node merely behind the published version is not listed (26-10-11): a
    publish waiting for its deploy is a choice, as a drain is, and the cluster
    card and Versions already say it. A deploy that failed is listed as its
    job; a node down while it ran, as the node.

    Nodes on an older HAProxy branch are one row for the cluster, since one
    deploy moves them all (26-12-25). Not for a node whose own package is to be
    updated first.
    """

    items: list[Item] = []
    for cluster in clusters:
        if not getattr(cluster, "configured", True):
            continue
        if cluster.stale:
            items.append(
                Item(
                    kind="reading",
                    severity="warning",
                    cluster=cluster.cluster,
                    subject=cluster.cluster,
                    #
                    # The time is the row's own, written after the message;
                    # the card's "Observed 12m ago" beside it read "status
                    # last read Observed 12m ago" (review 2026-10-22, 2-6).
                    #
                    message="status last read",
                    since=cluster.observed_at,
                    link=card_link(cluster.cluster),
                )
            )
            continue
        #
        # One line per node that is wrong: the node's own verdict names which
        # node. A node's time is the reading's, which says nothing about when
        # it went wrong, so there is none.
        #
        #
        # What the cluster itself is, before its nodes: a VIP in split brain
        # or with no owner while every node reports Online, and a reading that
        # failed or had no node in it. The worst states a cluster has, and the
        # list - with every monitor reading /status/attention.json - said
        # nothing of them (review 2026-10-22, 2-1).
        #
        fault = _severity(cluster.tone) if cluster.label in cluster_faults else None
        if fault is not None:
            items.append(
                Item(
                    kind="cluster",
                    severity=fault,
                    cluster=cluster.cluster,
                    subject=cluster.cluster,
                    message=f"{cluster.label} · {cluster.detail}",
                    since=None,
                    link=card_link(cluster.cluster),
                    # What kind of fault, so that acknowledging "no owner" does
                    # not hide "split brain" (review 2026-10-30, R7).
                    variant=f"{cluster.label} · {cluster.detail}",
                )
            )
        older = [node for node in cluster.nodes if node.older_haproxy and not node.package_message]
        if older:
            named = " and ".join(f"{node.name} ({node.older_haproxy})" for node in older)
            items.append(
                Item(
                    kind="haproxy_branch",
                    severity="warning",
                    cluster=cluster.cluster,
                    subject=cluster.cluster,
                    message=f"Deploy configuration to move HAProxy to {haproxy_versions.BRANCH}"
                    f" on {named}",
                    since=None,
                    link=card_link(cluster.cluster),
                    variant=haproxy_versions.BRANCH,
                    acknowledgeable=False,
                )
            )
        for node in cluster.nodes:
            #
            # Its own row and kind, so that acknowledging a node that is down
            # does not also hide that it needs preparing (B363).
            #
            if node.prepare_pending:
                items.append(
                    Item(
                        kind="preparation",
                        severity="warning",
                        cluster=cluster.cluster,
                        subject=node.name,
                        message="the node's preparation step differs from the one last run on it:"
                        " run  sudo haprion-node-prepare  on the node",
                        since=None,
                        link=card_link(cluster.cluster),
                    )
                )
            #
            # Its own kind too: a node left on an older haprion-node than the
            # manager's release carries (26-10-29). Updating it is `apt upgrade`
            # on the node, which nothing here can do for it.
            #
            if node.package_message:
                items.append(
                    Item(
                        kind="node_package",
                        severity="warning",
                        cluster=cluster.cluster,
                        subject=node.name,
                        message=node.package_message,
                        since=None,
                        link=card_link(cluster.cluster),
                    )
                )
            for engine in node.engines:
                items.append(
                    Item(
                        kind="node_package",
                        severity="warning",
                        cluster=cluster.cluster,
                        subject=node.name,
                        message=engine.message,
                        since=None,
                        link=card_link(cluster.cluster),
                        #
                        # The newest engine in the key: an acknowledged row
                        # comes back when a newer one is published.
                        #
                        variant=f"{engine.key} {engine.known}",
                    )
                )
            if node.host_name_message:
                items.append(
                    Item(
                        kind="host_name",
                        severity="warning",
                        cluster=cluster.cluster,
                        subject=node.name,
                        message=node.host_name_message,
                        since=None,
                        link=card_link(cluster.cluster),
                    )
                )
            severity = _severity(node.tone)
            if severity is None or node.label == drift_label:
                continue
            items.append(
                Item(
                    kind="node",
                    severity=severity,
                    cluster=cluster.cluster,
                    subject=node.name,
                    message=f"{node.label}" + (f" · {node.detail}" if node.detail else ""),
                    since=None,
                    link=card_link(cluster.cluster),
                    variant=node.label,
                )
            )
    return items


def from_services(lamps: Mapping[str, Mapping[str, Any]], *, chosen: Collection[str]) -> list[Item]:
    """Objects whose servers are not up, as the *Proxies* lamp says it (26-10-12).

    The lamp's own verdict and nothing else: red where no node reaches any of
    the object's servers, amber where some are down or down on one node. What
    the lamp leaves grey - no health check, nothing reported - is not a fault
    anybody can act on here; a node that is down is its own row. A lamp whose
    label is in `chosen` - every server drained, the site out of service - is a
    choice and is left to the *Operations* line, as B274 left every other one.
    A site out of service is left there with its servers down too: that is when
    they are worked on.
    """

    items: list[Item] = []
    for cluster, objects in lamps.items():
        for name, lamp in sorted(objects.items()):
            severity = _severity(lamp.tone)
            if severity is None or lamp.label in chosen:
                continue
            items.append(
                Item(
                    kind="service",
                    severity=severity,
                    cluster=cluster,
                    subject=name,
                    message=f"{lamp.label} · {lamp.detail}" if lamp.label else lamp.detail,
                    since=None,
                    link=f"/proxies/{cluster}/{name}#servers",
                )
            )
    return items


def from_certificates(
    registry: Any, clusters: Iterable[Any], *, registry_unreadable: bool = False
) -> list[Item]:
    """Certificates that run out, cannot be read, or whose copies are not where they belong.

    `registry_unreadable`: the manager answered and said it could not read the
    registry, so the list is the clusters' and an expiry may be missing from it.
    """

    items: list[Item] = []
    if registry_unreadable:
        items.append(
            Item(
                kind="certificate",
                severity="warning",
                cluster=None,
                subject="certificate registry",
                message="could not be read · the list is what the clusters serve",
                since=None,
                link="/certificates",
            )
        )
    if registry is not None:
        for row in (*registry.certificates, registry.interface):
            if row is None or getattr(row, "placeholder", False):
                continue
            #
            # The interface's own certificate is served by the manager, not
            # published to a target, so its row's state ("No targets") says
            # nothing; only its expiry counts.
            #
            state_tone = None if row.interface else row.state_tone
            tones = [tone for tone in (row.tone, state_tone) if _severity(tone)]
            if not tones:
                continue
            severity: Severity = "critical" if "critical" in tones else "warning"
            #
            # A certificate that goes nowhere - no target, not for installing by
            # hand, not the interface's - takes nothing down by expiring (26-11-02).
            #
            if not (row.interface or row.exportable or row.targets):
                severity = "warning"
            parts = []
            if _severity(row.tone):
                parts.append(_expires(row.expiry_label))
            #
            # A BMC's install that failed, or a BMC nobody confirmed (B536):
            # what it said, and its own page, where it is installed again or
            # confirmed again. *Install now* on the row itself where an install
            # can help; a BMC that is not trusted is sent nothing.
            #
            bmc = getattr(row, "bmc", None)
            on_bmc = bmc is not None and bool(_severity(state_tone))
            if _severity(state_tone):
                parts.append(
                    f"{row.state_label}: {row.state_detail}" if on_bmc else row.state_label
                )
            link = "/settings" if row.interface else "/certificates?view=registry"
            if on_bmc and bmc is not None:
                link = BMC_PAGE + bmc.address
            items.append(
                Item(
                    kind="certificate",
                    severity=severity,
                    cluster=None,
                    subject=row.identifier,
                    message=" · ".join(part for part in parts if part),
                    since=None,
                    link=link,
                    install=f"{link}/install"
                    if on_bmc
                    and bmc is not None
                    and bmc.status not in {"untrusted", "installing"}
                    and not row.state_active
                    else "",
                )
            )
        served = registry.served
        if served is not None and _severity(served.tone):
            items.append(
                Item(
                    kind="certificate",
                    severity=_severity(served.tone) or "warning",
                    cluster=None,
                    subject=served.server_name,
                    message=f"the interface's certificate · {_expires(served.expiry_label)}",
                    since=None,
                    link="/settings",
                )
            )
        return items
    #
    # Without a registry, the cluster listings are the only word.
    #
    for cluster in clusters:
        for row in cluster.certificates:
            found = _severity(row.tone)
            if found is None or not row.referenced:
                continue
            items.append(
                Item(
                    kind="certificate",
                    severity=found,
                    cluster=cluster.cluster,
                    subject=row.identifier,
                    message=_expires(row.expiry_label),
                    since=None,
                    link="/certificates",
                )
            )
    return items


def from_backups(clusters: Iterable[Any]) -> list[Item]:
    items: list[Item] = []
    for cluster in clusters:
        severity = _severity(cluster.tone)
        if severity is None or not getattr(cluster, "configured", True):
            continue
        items.append(
            Item(
                kind="backup",
                severity=severity,
                cluster=cluster.cluster,
                subject=cluster.cluster,
                message=f"node backup · {cluster.label}",
                since=None,
                link="/backups",
            )
        )
    return items


DATABASE_JOBS = (
    ("dump", "Database dump", "sudo systemctl start haprion-backup.service"),
    ("restore_check", "Restore check", "sudo systemctl start haprion-restore-check.service"),
)


def from_database_jobs(jobs: Mapping[str, Any] | None) -> list[Item]:
    """A database dump or restore check whose last run failed (B400); nothing for one that is
    not installed or has not failed. The row's text is the command to run: starting the
    unit, because the row reads the unit's last result, which only a run of the unit changes."""

    items: list[Item] = []
    for name, subject, command in DATABASE_JOBS:
        job = (jobs or {}).get(name)
        if not isinstance(job, Mapping) or job.get("last_result") in (None, "", "success"):
            continue
        items.append(
            Item(
                kind="manager",
                severity="critical",
                cluster=None,
                subject=subject,
                message=f"failed; run {command}",
                since=None,
                link="/",
            )
        )
    return items


def from_waf(ineffective: Iterable[tuple[str, str, Any]], *, describe: Any) -> list[Item]:
    """Published exceptions the findings show are not taking effect."""

    return [
        Item(
            kind="waf",
            severity="warning",
            cluster=cluster,
            subject=name,
            message=f"WAF exception {describe(exception, name)} is not working",
            since=None,
            link="/waf?view=exceptions",
        )
        for cluster, name, exception in sorted(
            ineffective, key=lambda found: (found[0], found[1], str(found[2]))
        )
    ]


def from_changed_patches(changed: Mapping[tuple[str, str, str], datetime]) -> list[Item]:
    """A virtual patch changed since an object let it through (26-12-25).

    The change may be the very fault the exception is there for, put right, and
    nobody looks at the exceptions to find out. The day it changed is in the
    variant, so an acknowledged row - the exception kept - comes back when the
    patch is changed again.
    """

    return [
        Item(
            kind="patch_exception",
            severity="warning",
            cluster=cluster,
            subject=name,
            message=f"{patch} has changed since it was let through",
            since=since,
            link=f"/waf?view=exceptions&cluster={cluster}",
            #
            # Digested: a patch's name may be as long as the field the variant
            # is posted in.
            #
            variant=hashlib.sha256(
                f"{patch} {since.astimezone(UTC).isoformat()}".encode()
            ).hexdigest(),
        )
        for (cluster, name, patch), since in sorted(changed.items())
    ]


#
# So many addresses named in a row; the rest are a number.
#
MOST_SPARED = 3


def from_log_only(spared: Mapping[tuple[str, str], Sequence[str]]) -> list[Item]:
    """A published proxy whose WAF blocks, and only logs what somebody sends (26-12-27).

    Meant for while the WAF is tuned, and nothing else says that it is still
    there: the site works, and works for whoever left it. Whose requests they
    are is in the variant, so an acknowledged row comes back when the list changes.
    """

    return [
        Item(
            kind="waf_log_only",
            severity="warning",
            cluster=cluster,
            subject=name,
            message="The WAF never blocks requests from "
            + ", ".join(entries[:MOST_SPARED])
            + (f" and {len(entries) - MOST_SPARED} more" if len(entries) > MOST_SPARED else ""),
            since=None,
            link=f"/proxies/{cluster}/{name}",
            variant=hashlib.sha256("\n".join(sorted(entries)).encode()).hexdigest(),
        )
        for (cluster, name), entries in sorted(spared.items())
    ]


def from_traffic_logs(nodes: Iterable[Any], *, now: datetime) -> list[Item]:
    """The log page's warning per node, less the minutes a burst takes to catch up (26-10-12).

    A collection that failed, has not succeeded for five minutes or never
    reached the node wants somebody. Catching up after a burst heals itself in
    a run or two and is left to the log page; a node still behind after that is
    listed, as one with older days waiting is.
    """

    items: list[Item] = []
    for node in nodes:
        #
        # A node still being joined has no keys in place yet; the collector
        # does not count it either (26-10-27, F25).
        #
        if node.being_joined(now=now):
            continue
        stale = node.stale_seconds(now=now)
        message = ""
        if node.latest_attempt_failed() and node.outcome == "budget":
            message = (
                "log collection paused: this node's logs are most of the manager's copy"
                " until midnight UTC"
                if node.budget_reason == "share"
                else "log collection paused: the manager's copy is over its space budget"
            )
        elif node.latest_attempt_failed() and node.outcome == "clock":
            message = "log collection failed: the node's clock differs from the manager's"
        elif node.latest_attempt_failed():
            message = f"log collection failed ({node.outcome})"
        elif stale is None:
            message = "log collection has never reached the node"
        elif stale > LOG_STALE_SECONDS:
            message = f"log collection last succeeded {int(stale // 60)} min ago"
        elif node.lasting_backlog():
            message = "log collection behind" + (
                f" · {labels.counted(node.pending_days, 'older day')} waiting"
                if node.pending_days
                else f" for {node.behind_runs} runs"
            )
        if message:
            items.append(
                Item(
                    kind="logs",
                    severity="warning",
                    cluster=node.cluster,
                    subject=node.node,
                    message=message,
                    since=node.last_success,
                    link="/logs",
                )
            )
        if node.import_paused:
            items.append(
                Item(
                    kind="logs",
                    severity="warning",
                    cluster=node.cluster,
                    subject=node.node,
                    message="log import paused: the database is over its space budget"
                    " until midnight UTC",
                    since=node.last_success,
                    link="/logs",
                )
            )
        #
        # The WAF journal is read apart from the traffic log, and a node whose
        # traffic is current can still have no findings collected: an empty
        # *Findings* list reads as no attacks (review 2026-11-05, T03).
        #
        # A burst that is read out within minutes is left to the pages, as the
        # traffic log's is above.
        #
        waf_stale = node.waf_stale_seconds(now=now)
        if node.waf_failed() and not (
            node.waf_behind() and waf_stale is not None and waf_stale <= LOG_STALE_SECONDS
        ):
            items.append(
                Item(
                    kind="logs",
                    severity="warning",
                    cluster=node.cluster,
                    subject=node.node,
                    message="WAF findings behind"
                    if node.waf_behind()
                    else f"WAF findings not collected ({node.waf_outcome})",
                    since=node.waf_last_success,
                    link="/waf",
                )
            )
    return items


def from_traffic_stream(status_rows: Iterable[Any], *, unread: Collection[str] = ()) -> list[Item]:
    """Each node that drops its traffic stream (R3) or leaves its day file unguarded (B403).

    Unguarded: the day file still takes traffic lines from any local account.
    The readings are the engine's (`cluster_status.traffic_stream_problem`,
    `traffic_stream_unguarded`), the same `haprion-status` prints. Dropping is
    critical: nothing reaches the node's own log or any receiver until it is
    put right, and nothing else says so (review 2026-10-30-igen). A cluster
    whose reading is old (`unread`) is not judged by it: its own row says it
    was not read (review 2026-10-30, E5).
    """

    items: list[Item] = []
    for row in status_rows:
        if row.cluster in unread:
            continue
        result = row.result if isinstance(getattr(row, "result", None), Mapping) else {}
        for entry in result.get("nodes") or ():
            if not isinstance(entry, Mapping) or not entry.get("status_ok"):
                continue
            status = entry.get("status")
            if not isinstance(status, Mapping):
                continue
            reason = traffic_stream_problem(status)
            if reason is not None:
                items.append(
                    Item(
                        kind="traffic_stream",
                        severity="critical",
                        cluster=row.cluster,
                        subject=str(entry.get("name", "")),
                        message=f"drops its traffic log: {reason}",
                        since=None,
                        link=card_link(row.cluster),
                    )
                )
            #
            # A warning: nothing is lost, and the node takes HAProxy's lines;
            # what is missing is the guard against another account's (B403).
            #
            unguarded = traffic_stream_unguarded(status)
            if unguarded is not None:
                items.append(
                    Item(
                        kind="traffic_stream",
                        severity="warning",
                        cluster=row.cluster,
                        subject=str(entry.get("name", "")),
                        message=f"traffic log unguarded: {unguarded}",
                        since=None,
                        link=card_link(row.cluster),
                    )
                )
    return items


RECEIVER_ARROW = " → "


def _receiver_subject(node: str, receiver: str | None) -> str:
    """The node, and the receiver when the row is about one: what an acknowledgement names (B406).

    Acknowledging one receiver's row must not hide another receiver's on the
    same node.
    """

    return f"{node}{RECEIVER_ARROW}{receiver}" if receiver else node


def _traffic_log(message: str, receiver: str | None) -> str:
    """The engine's line without the receiver, which the row's subject already names."""

    return (
        message.replace(f"traffic log to {receiver}: ", "traffic log: ", 1) if receiver else message
    )


def from_log_forwarding(
    status_rows: Iterable[Any], *, now: datetime, unread: Collection[str] = ()
) -> list[Item]:
    """Each node's receivers whose queue is long, not emptied, or dropped lines (B289).

    The reading of the figures is the engine's (`haprion.log_forwarding`), the
    same the terminal's status command prints. A queue that has not been empty
    for FORWARD_WAITING is the poller's to say (`forward_waiting_since`): on a
    quiet cluster a receiver out of reach shows as a few lines that never leave,
    long before the queue is long (26-10-12, external behind a closed firewall).
    A cluster whose reading is old (`unread`) says nothing here: the time that
    has passed since is not time the lines waited (review 2026-10-30, E5).
    """

    items: list[Item] = []
    for row in status_rows:
        if row.cluster in unread:
            continue
        result = row.result if isinstance(getattr(row, "result", None), Mapping) else {}
        for entry in result.get("nodes") or ():
            if not isinstance(entry, Mapping) or not entry.get("status_ok"):
                continue
            status = entry.get("status")
            if not isinstance(status, Mapping):
                continue
            forwarding = status.get("log_forwarding")
            found = log_forwarding.problems(forwarding)
            for problem in found:
                items.append(
                    Item(
                        kind="forwarding",
                        severity=problem.severity,
                        cluster=row.cluster,
                        subject=_receiver_subject(str(entry.get("name", "")), problem.receiver),
                        message=_traffic_log(problem.message, problem.receiver),
                        since=None,
                        link=f"/settings/clusters/{row.cluster}#delivery",
                    )
                )
            said = {problem.receiver for problem in found if problem.receiver}
            waiting = entry.get("forward_waiting_since")
            reasons = {
                str(receiver.get("name")): log_forwarding.unreached(receiver)
                for receiver in (
                    forwarding.get("receivers") if isinstance(forwarding, Mapping) else None
                )
                or ()
                if isinstance(receiver, Mapping)
            }
            queued = {
                str(receiver.get("name")): receiver.get("queued")
                for receiver in (
                    forwarding.get("receivers") if isinstance(forwarding, Mapping) else None
                )
                or ()
                if isinstance(receiver, Mapping)
            }
            for name, stamp in sorted(waiting.items() if isinstance(waiting, Mapping) else ()):
                try:
                    since = datetime.fromisoformat(str(stamp))
                except ValueError:
                    continue
                if name in said or now - since < FORWARD_WAITING:
                    continue
                lines = queued.get(name)
                items.append(
                    Item(
                        kind="forwarding",
                        severity="warning",
                        cluster=row.cluster,
                        subject=_receiver_subject(str(entry.get("name", "")), name),
                        message="traffic log: "
                        + (
                            f"{labels.counted(lines, 'line')} "
                            if isinstance(lines, int) and not isinstance(lines, bool)
                            else ""
                        )
                        + "not delivered"
                        + (f" ({reasons[name]})" if reasons.get(name) else ""),
                        since=since,
                        link=f"/settings/clusters/{row.cluster}#delivery",
                    )
                )
    return items


#
# One reading a minute: a few in a row, as a receiver's queue is given.
#
DNS_TCP_FAILING = FORWARD_WAITING


def from_dns_over_tcp(
    status_rows: Iterable[Any], *, now: datetime, unread: Collection[str] = ()
) -> list[Item]:
    """The dns servers that answer over UDP and not over TCP (26-12-25).

    A warning: dnsdist goes on using the server, and most answers fit in UDP.
    The long ones, which the client asks for again over TCP, are lost.
    """

    items: list[Item] = []
    for row in status_rows:
        result = row.result if isinstance(getattr(row, "result", None), Mapping) else {}
        for entry in result.get("nodes") or () if row.cluster not in unread else ():
            status = entry.get("status") if isinstance(entry, Mapping) else None
            if not isinstance(status, Mapping) or not entry.get("status_ok"):
                continue
            stamps = entry.get("dns_tcp_failing_since")
            for name, server in sorted(dns_tcp.failing(status).items()):
                stamp = stamps.get(name) if isinstance(stamps, Mapping) else None
                try:
                    since = datetime.fromisoformat(str(stamp))
                except ValueError:
                    continue
                if now - since < DNS_TCP_FAILING:
                    continue
                obj = str(server.get("object") or "")
                items.append(
                    Item(
                        kind="dns_tcp",
                        severity="warning",
                        cluster=row.cluster,
                        subject=_receiver_subject(
                            str(entry.get("name", "")), f"{server.get('host')}:{server.get('port')}"
                        ),
                        message=f"{obj}: answers over UDP but not over TCP"
                        f" ({server.get('error') or 'no answer'})",
                        since=since,
                        link=f"/proxies/{row.cluster}/{obj}#servers" if obj else "/proxies",
                        #
                        # Two objects may ask the same server different things.
                        #
                        variant=obj,
                    )
                )
    return items


#
# How long a receiver may leave a newly written copy unfetched before it is a
# row (B496, 10): a week, so a receiver that fetches weekly is never one.
#
UNFETCHED_AFTER = timedelta(days=7)


def from_receiver_fetches(registry: Any, *, now: datetime) -> list[Item]:
    """Receivers that have not fetched a copy written for them a week ago (B498).

    Read from the registry view's receiver targets, which carry the time the
    copy was written and the receiver's newest fetch. Nothing for a receiver
    whose fetches the manager cannot vouch for: the source they are read from
    was never read, or was first read after the copy was written. The copy's
    time is in the variant, so an acknowledged row comes back when the next
    renewal is not fetched either.
    """

    items: list[Item] = []
    for certificate in getattr(registry, "certificates", ()) or ():
        for target in certificate.targets:
            if (
                target.kind != "receiver"
                or not target.fetches_known
                or target.published_at is None
                or now - target.published_at < UNFETCHED_AFTER
                or target.fetched_since_published
            ):
                continue
            items.append(
                Item(
                    kind="certificate",
                    severity="warning",
                    cluster=None,
                    subject=target.name,
                    message=f"has not fetched {certificate.identifier}, written for it "
                    f"{moments.day(target.published_at)}",
                    since=target.published_at,
                    link="/certificates/receivers",
                    variant=target.published_at.astimezone(UTC).isoformat(),
                )
            )
    return items


def from_packages(rows: Sequence[PackageWaiting]) -> list[Item]:
    """The manager's packages with a newer version waiting in the repository (0088, B357).

    A fix that is published and not installed. The version waiting is in the
    row's subject, so an acknowledged row comes back when a newer one arrives.
    """

    return [
        Item(
            kind="manager",
            severity="warning",
            cluster=None,
            subject=f"{row.name} {short_version(row.available)}",
            message=f"waits in the repository; {short_version(row.installed)} is installed;"
            " run sudo apt upgrade",
            since=row.read_at,
            link="/",
        )
        for row in rows
    ]


#
# How much of an engine's refusal a row carries: one line, with the whole
# message on the page it links to.
#
REGENERATION_MESSAGE = 160


def regeneration_page(cluster: str) -> str:
    """Where the difference is read and the decision made."""

    return f"/history/{cluster}/regenerated"


def regeneration_cause(cause: Mapping[str, Any]) -> str | None:
    """One cause the engine could name, in words; none for a kind this does not know."""

    kind = cause.get("kind")
    if kind == "rule_set":
        published, installed = cause.get("published"), cause.get("installed")
        if published == installed:
            return f"the WAF rule files of version {installed} are not the published ones"
        return f"the WAF rule set {published} → {installed}"
    if kind == "generator":
        try:
            newer = int(str(cause.get("installed"))) > int(str(cause.get("published")))
        except ValueError:
            return None
        return (
            "a newer version writes the configuration differently"
            if newer
            else "the published version was written by a newer product than the installed one"
        )
    if kind == "addresses":
        return "the nodes' addresses are not the published ones"
    if kind == "path_lists":
        lists = [str(name) for name in cause.get("lists") or () if isinstance(name, str)]
        if not lists:
            return None
        plural = "s" if len(lists) > 1 else ""
        return f"the path list{plural} {', '.join(lists)} changed under Settings"
    return None


#
# The causes an upgrade brings. The others are something somebody changed here.
#
UPGRADE_CAUSES = frozenset({"generator", "rule_set"})


def after_an_upgrade(result: Mapping[str, Any]) -> bool:
    """Whether an upgrade made the difference (26-12-25).

    A difference with no cause named is one too: the installed release writes
    the same configuration in another form.
    """

    kinds = {
        cause.get("kind") for cause in result.get("causes") or () if isinstance(cause, Mapping)
    }
    return not kinds or bool(kinds & UPGRADE_CAUSES)


def regeneration_variant(result: Mapping[str, Any]) -> str:
    """A short digest of the answer, so a later, different difference is a new row.

    Everything but the fingerprint, which moves with the inputs rather than
    with the difference: an acknowledged difference stays acknowledged while it
    is the same one.
    """

    kept = {key: value for key, value in result.items() if key != "fingerprint"}
    encoded = json.dumps(kept, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()[:16]


def regeneration_changes(rows: Iterable[Any]) -> frozenset[str]:
    """The clusters whose reading says publishing again would change what runs (B437)."""

    return frozenset(
        row.cluster
        for row in rows
        if row.outcome == "done"
        and isinstance(row.result, Mapping)
        and row.result.get("outcome") == "changed"
    )


def from_regeneration(rows: Iterable[Any]) -> list[Item]:
    """Clusters where publishing again would change the files, or would be refused (0.99.11, B614).

    Only from a reading that was made: a failed one says nothing, and neither
    does an answer of unchanged or unpublished.
    """

    items: list[Item] = []
    for row in sorted(rows, key=lambda reading: reading.cluster):
        result = row.result
        if row.outcome != "done" or not isinstance(result, Mapping):
            continue
        outcome = result.get("outcome")
        #
        # Every difference, also one in how the files read and not in what the
        # nodes do (B614, revising B493): the page it leads to publishes and deploys
        # a version either way, and a difference the card alone offered was
        # missed. The cause, where one is known, says which kind it is.
        #
        if outcome == "changed":
            causes = [
                said
                for cause in result.get("causes") or ()
                if isinstance(cause, Mapping) and (said := regeneration_cause(cause))
            ]
            #
            # What to do, in the button's own words (B433, 26-11-02): the row
            # said what would differ and left the reader asking what changes
            # and whether to act. The cause, where one is known, stays.
            #
            message = "Publish & deploy to apply the update" + (
                f" ({', '.join(causes)})" if causes else ""
            )
        elif outcome == "refused":
            why = str(result.get("message") or "").strip()
            if len(why) > REGENERATION_MESSAGE:
                why = why[: REGENERATION_MESSAGE - 1] + "…"
            message = (
                f"The installed version cannot publish {row.cluster}'s configuration again"
                + (f": {why}" if why else "")
            )
        else:
            continue
        items.append(
            Item(
                kind="regeneration",
                severity="warning",
                cluster=row.cluster,
                subject=row.cluster,
                message=message,
                since=None,
                link=regeneration_page(row.cluster),
                variant=regeneration_variant(result),
                # A refusal can need a release to put right, and can be left.
                acknowledgeable=outcome != "changed" or not after_an_upgrade(result),
            )
        )
    return items


def handwritten_page(cluster: str) -> str:
    """Where the files changed by hand are read and published (B529)."""

    return f"/history/{cluster}/handwritten"


def handwritten_files(result: Mapping[str, Any], *, at_most: int = 3) -> str:
    """The files waiting, for one line: the first few and how many more."""

    paths = [
        str(item.get("path"))
        for item in result.get("pending") or ()
        if isinstance(item, Mapping) and item.get("path")
    ]
    shown = ", ".join(paths[:at_most])
    return shown + (f" and {len(paths) - at_most} more" if len(paths) > at_most else "")


def from_handwritten(rows: Iterable[Any]) -> list[Item]:
    """Clusters whose core/ or manual/ holds files changed by hand and not published (B529).

    Only from a reading that was made. A draft that cannot be published - a
    link, a file that is not text - is a row too: until it is fixed, no
    publish of the cluster goes through, from the terminal or from here.
    """

    items: list[Item] = []
    for row in sorted(rows, key=lambda reading: reading.cluster):
        result = row.result
        if row.outcome != "done" or not isinstance(result, Mapping):
            continue
        state = result.get("state")
        if state == "pending":
            message = f"Handwritten changes not published: {handwritten_files(result)}"
            variant = str(result.get("fingerprint") or "")[:16]
        elif state == "refused":
            why = str(result.get("message") or "").strip()
            if len(why) > REGENERATION_MESSAGE:
                why = why[: REGENERATION_MESSAGE - 1] + "…"
            message = "Handwritten changes cannot be published" + (f": {why}" if why else "")
            variant = hashlib.sha256(why.encode("utf-8")).hexdigest()[:16]
        else:
            continue
        items.append(
            Item(
                kind="handwritten",
                severity="warning",
                cluster=row.cluster,
                subject=row.cluster,
                message=message,
                since=None,
                link=handwritten_page(row.cluster),
                variant=variant,
            )
        )
    return items


def from_api_tokens(rows: Sequence[ApiToken], *, now: datetime) -> list[Item]:
    """API tokens that end within the warning, or ended and are still listed (B416).

    A revoked token was ended on purpose and says nothing. The variant tells
    "ending" from "ended", so an acknowledgement of the warning does not hide
    the day the token stops working.
    """

    items: list[Item] = []
    for token in sorted(rows, key=lambda row: row.name):
        if not api_tokens.ends_soon(token, now):
            continue
        if token.expires_at <= now:
            message, variant = f"API token expired {moments.day(token.expires_at)}", "ended"
        else:
            days = (token.expires_at - now).days
            when = f"in {labels.counted(days, 'day')}" if days else "within a day"
            message, variant = f"API token expires {when}", "ending"
        items.append(
            Item(
                kind="api_token",
                severity="warning",
                cluster=None,
                subject=token.name,
                message=message,
                since=None,
                link="/settings/api-tokens",
                variant=variant,
            )
        )
    return items


#
# How old the list kept may be before a failing fetch is said (B619): two of
# its intervals, and a day at least. A source that is away for an hour, or for
# a night, is not something to act on; the list's row shows it all the same.
#
BLOCKLIST_INTERVALS = 2
BLOCKLIST_STALE = timedelta(hours=24)


def from_blocklists(
    listed: Sequence[Blocklist], states: Sequence[BlocklistState], *, now: datetime
) -> list[Item]:
    """Blocklists whose fetches fail and whose kept list is old (B496, 13; B500, B619).

    As the poller last read the timer. The nodes keep the last good list, so a
    failure refuses nobody new and lets nobody through who was refused; it is a
    warning. The list kept is the variant, so an acknowledged row comes back
    after the next good fetch fails in its turn. A list that has never been
    fetched refuses nobody, and is said at the first failure. A version held
    for growing too far waits for *Accept*, so it is said at once (B632); the
    list kept is its variant, since the source's next version is held anew. A
    list Settings no longer defines says nothing.
    """

    every = {row.name: timedelta(hours=row.every_hours) for row in listed}
    items: list[Item] = []
    for state in sorted(states, key=lambda row: row.name):
        if state.name not in every:
            continue
        if state.held_at is not None:
            kept = state.fetched_at.astimezone(UTC).isoformat() if state.fetched_at else "never"
            items.append(
                Item(
                    kind="blocklist",
                    severity="warning",
                    cluster=None,
                    subject=state.name,
                    message=(
                        f"a new version is held until somebody accepts it: {state.held_reach}; "
                        "the last one is kept"
                    ),
                    since=state.held_at,
                    link="/settings#blocklists",
                    variant=f"held {kept}",
                )
            )
            continue
        if state.failed_at is None:
            continue
        if state.failed_at != state.attempted_at:
            continue
        allowed = max(BLOCKLIST_INTERVALS * every[state.name], BLOCKLIST_STALE)
        if state.fetched_at is not None and now - state.fetched_at <= allowed:
            continue
        reason = state.error.rstrip(".") or "no reason was given"
        if state.fetched_at is None:
            message = f"blocklist has never been fetched: {reason}"
        else:
            message = (
                f"blocklist could not be fetched: {reason}; "
                f"the list fetched {moments.moment(state.fetched_at)} is kept"
            )
        items.append(
            Item(
                kind="blocklist",
                severity="warning",
                cluster=None,
                subject=state.name,
                message=message,
                since=state.failed_at,
                link="/settings#blocklists",
                variant=state.fetched_at.astimezone(UTC).isoformat()
                if state.fetched_at
                else "never",
            )
        )
    return items


#
# How long after a list's time a pass may be late before it is said (a pass is
# due every 15 minutes), and how long a written file may take to reach the
# nodes: two passes. The reading of a cluster's lists and of its nodes are
# compared when they were taken within five minutes of each other.
#
BLOCKLIST_LATE = timedelta(hours=1)
BLOCKLIST_REACHES = timedelta(minutes=30)
BLOCKLIST_READINGS_APART = timedelta(minutes=5)


def from_blocklist_timer(
    listed: Sequence[Blocklist], states: Sequence[BlocklistState], *, now: datetime
) -> list[Item]:
    """Lists the refresh timer has not tried for much longer than they ask (review 2026-11-13, BL06).

    A stopped timer, a pass that hangs and a pass that stops before it writes
    its state all look the same from here: nothing changes, and the lists age
    while their rows look fine. A list is tried at its interval, or hourly
    while it fails; `BLOCKLIST_LATE` is the slack. A list never tried counts
    from its last save, which starts a pass. The state is the poller's last
    reading, so a poller that has not read lately says nothing here.
    """

    seen = {state.name: state for state in states}
    items: list[Item] = []
    for row in sorted(listed, key=lambda item: item.name):
        state = seen.get(row.name)
        if state is not None and now - state.seen_at > BLOCKLIST_LATE:
            continue
        if state is None or state.attempted_at is None:
            last, wait = row.updated_at, timedelta(0)
        else:
            failed = state.failed_at is not None and state.failed_at == state.attempted_at
            hours = min(row.every_hours, 1) if failed else row.every_hours
            last, wait = state.attempted_at, timedelta(hours=hours)
        if now - last <= wait + BLOCKLIST_LATE:
            continue
        items.append(
            Item(
                kind="blocklist",
                severity="warning",
                cluster=None,
                subject=row.name,
                message=(
                    f"the manager has not refreshed this blocklist since {moments.moment(last)}; "
                    "its refresh timer may have stopped"
                    if state is not None and state.attempted_at is not None
                    else "the manager has not fetched this blocklist yet; "
                    "its refresh timer may have stopped"
                ),
                since=last,
                link="/settings#blocklists",
                variant="late",
            )
        )
    return items


def from_sent_files(
    certificate_rows: Iterable[Any],
    status_rows: Iterable[Any],
    *,
    unread: Collection[str] = (),
) -> list[Item]:
    """Nodes that do not carry a cluster's current blocklists or virtual patches (BL06, B628)."""

    listings, statuses = tuple(certificate_rows), tuple(status_rows)
    return [
        *_behind_the_manager(listings, statuses, "blocklists", unread),
        *_behind_the_manager(listings, statuses, "vpatch_rules", unread),
    ]


def _behind_the_manager(
    certificate_rows: Iterable[Any], status_rows: Iterable[Any], key: str, unread: Collection[str]
) -> list[Item]:
    """The nodes whose file under `key` is not the manager's, whatever stopped it (review 2026-11-13, BL06).

    The manager's file is the hash the cluster's certificate listing carries
    under `key`; the node's is the one it reports under the same key, as it
    does for its certificates. A file written less than `BLOCKLIST_REACHES`
    before the node was read is not late yet. A node whose package does not
    report lists is the deploy's to say, and a cluster whose reading is old
    (`unread`) says nothing, as for the log forwarding.
    """

    statuses = {row.cluster: row for row in status_rows}
    items: list[Item] = []
    for listing in certificate_rows:
        status = statuses.get(listing.cluster)
        files = listing.result.get(key) if isinstance(listing.result, Mapping) else None
        if (
            status is None
            or listing.cluster in unread
            or not isinstance(files, list)
            or abs(status.observed_at - listing.observed_at) > BLOCKLIST_READINGS_APART
        ):
            continue
        result = status.result if isinstance(status.result, Mapping) else {}
        for entry in result.get("nodes") or ():
            node_status = entry.get("status") if isinstance(entry, Mapping) else None
            if not entry.get("status_ok") or not isinstance(node_status, Mapping):
                continue
            carried = node_status.get(key)
            if not isinstance(carried, list):
                continue
            held = {
                str(item.get("id")): item.get("fingerprint_sha256")
                for item in carried
                if isinstance(item, Mapping)
            }
            behind: dict[str, datetime] = {}
            for file in files:
                if not isinstance(file, Mapping):
                    continue
                try:
                    written = datetime.fromisoformat(str(file["written_at"]))
                except (KeyError, ValueError):
                    continue
                if (
                    held.get(str(file.get("id"))) != file.get("fingerprint_sha256")
                    and status.observed_at - written >= BLOCKLIST_REACHES
                ):
                    behind[str(file.get("id"))] = written
            if not behind:
                continue
            names = ", ".join(sorted(behind))
            since = min(behind.values())
            patches = key == "vpatch_rules"
            missing = "virtual patches" if patches else f"blocklist {names}"
            items.append(
                Item(
                    kind="virtual_patching" if patches else "blocklist",
                    severity="warning",
                    cluster=listing.cluster,
                    subject=str(entry.get("name", "")),
                    message=(
                        f"{entry.get('name', '')} does not have the current {missing}; "
                        f"the manager wrote {'them' if patches else 'it'} {moments.moment(since)} "
                        f"and {'they have' if patches else 'it has'} not reached the node"
                    ),
                    since=since,
                    link="/settings#virtual-patching" if patches else "/settings#blocklists",
                    variant=names,
                )
            )
    return items


def from_virtual_patching(state: VpatchState | None, *, now: datetime) -> list[Item]:
    """A source of virtual patches that does not answer, and a refresh that stands still (B628).

    Judged a source at a time, as a blocklist is: its patches in force stay,
    so a failure is said once they are older than two intervals and at least a
    day, and patches never fetched at the first failure. A version held for
    being much smaller waits for *Accept*, and is said at once (B632), as is
    that the sources could not be put together (B633): no new patch reaches a
    node until they are. The reading is the poller's last one, so an old one
    says nothing here. With the feature off nothing is fetched, and nothing is
    wrong.
    """

    if state is None or not state.enabled or now - state.seen_at > BLOCKLIST_LATE:
        return []
    found = [item for source in state.sources if (item := _from_patch_source(source, now=now))]
    if state.failed_at is not None:
        reason = state.error.rstrip(".") or "no reason was given"
        kept = f"; those of {moments.moment(state.taken_at)} are kept" if state.taken_at else ""
        found.append(
            _patching_item(
                "Virtual patching",
                f"the sources' patches could not be put together: {reason}{kept}",
                state.failed_at,
                "not together",
            )
        )
    return found


def _patching_item(subject: str, message: str, since: datetime, variant: str) -> Item:
    return Item(
        kind="virtual_patching",
        severity="warning",
        cluster=None,
        subject=subject,
        message=message,
        since=since,
        link="/settings#virtual-patching",
        variant=variant,
    )


def _from_patch_source(source: VpatchSource, *, now: datetime) -> Item | None:
    every = timedelta(hours=source.every_hours)
    failed = source.failed_at is not None and source.failed_at == source.attempted_at
    wait = min(every, timedelta(hours=1)) if failed else every
    if source.attempted_at is not None and now - source.attempted_at > wait + BLOCKLIST_LATE:
        since = source.attempted_at
        message = (
            f"the manager has not asked for new patches since {moments.moment(since)}; "
            "its refresh timer may have stopped"
        )
        variant = "late"
    elif source.held_at is not None:
        since = source.held_at
        message = (
            "a new version is held until somebody accepts it: "
            f"{source.held_patches} patches, against {source.patches} in force"
        )
        variant = f"held {source.held_version}"
    elif failed and (
        source.fetched_at is None
        or now - source.fetched_at > max(BLOCKLIST_INTERVALS * every, BLOCKLIST_STALE)
    ):
        since = source.failed_at or now
        reason = source.error.rstrip(".") or "no reason was given"
        if source.fetched_at is None:
            message, variant = f"the patches have never been fetched: {reason}", "never"
        else:
            message = (
                f"the patches could not be updated: {reason}; "
                f"those fetched {moments.moment(source.fetched_at)} are kept"
            )
            variant = source.fetched_at.astimezone(UTC).isoformat()
    else:
        return None
    kind = vpatch_store.KIND.get(source.source)
    return _patching_item(kind.name if kind else source.source, message, since, variant)


def from_manager(
    *,
    cluster_list_at: datetime | None,
    poller_silent_after: timedelta,
    rows: Sequence[Job],
    writes: bool,
    horizons: Mapping[str, date | None],
    now: datetime,
    maintained_at: datetime | None = None,
    claim_pause: ClaimPause | None = None,
) -> list[Item]:
    """The manager's own services, read from what they leave in the database.

    The interface cannot ask systemd (it runs without that right), so each
    service is judged by its trace (review 2026-10-18 S1/A8, B333): the poller
    writes the cluster list on every manager cycle, which says it runs (each
    cluster's own reading is judged by its own age); the worker takes a queued job within
    seconds while writes are on, and keeps the lease of the one it runs;
    `haprion-retention` creates daily partitions ahead of time every night.
    """

    items: list[Item] = []
    if cluster_list_at is None or now - cluster_list_at > poller_silent_after:
        items.append(
            Item(
                kind="manager",
                severity="critical",
                cluster=None,
                subject="poller",
                message="the poller (haprion-poller) has not run its cycle;"
                " see systemctl status haprion-poller; last cycle"
                if cluster_list_at
                else "the poller (haprion-poller) has never run its cycle;"
                " see systemctl status haprion-poller",
                since=cluster_list_at,
                link="/",
            )
        )
    #
    # A held job waits for an admin, not for the worker (0082): it is its own
    # row, and never the worker's silence. Held at the worker's start or by
    # `haprion-backup after-restore`, which starts nothing (review 26-10-29, R04).
    #
    held = [job for job in rows if job.waits_for_decision]
    if held:
        items.append(
            Item(
                kind="manager",
                severity="warning",
                cluster=None,
                subject="held jobs",
                message=f"{labels.counted(len(held), 'job')} held after a restart or a restore {'waits' if len(held) == 1 else 'wait'} for Run or Discard",
                since=min(job.held_since for job in held if job.held_since is not None),
                link="/jobs",
            )
        )
    #
    # A running job whose lease ran out long ago: its worker is stopped, hung
    # or crashing, or waits for what will not come by itself (review 26-10-29,
    # Q01/R01). By job, so an acknowledgement names that job alone. Not with
    # writes off, when no job moves on purpose, as the worker's row (A2).
    #
    for job in rows:
        if jobs_module.no_worker(job, now, writes=writes):
            items.append(
                Item(
                    kind="manager",
                    severity="critical",
                    cluster=job.cluster,
                    subject=f"job {job.id}",
                    message="running, but no worker has held it since",
                    since=job.lease_lapsed_since,
                    link=f"/jobs?job={job.id}#job-{job.id}",
                )
            )
    #
    # Only a job under a living lease holds the worker's row back: a job its
    # worker left is what a worker that died leaves. Nor is it raised while a
    # release pauses the claims (Q06): the worker then does as it should.
    #
    waiting = [job for job in rows if job.state == "pending" and not job.waits_for_decision]
    running = any(
        job.state == "running" and not job.waits_for_decision and job.lease_lapsed_since is None
        for job in rows
    )
    untaken = [
        job for job in waiting if jobs_module.not_taken(job, now, writes=writes, pause=claim_pause)
    ]
    if untaken and not running:
        oldest = min(job.created_at for job in waiting)
        items.append(
            Item(
                kind="manager",
                severity="critical",
                cluster=None,
                subject="worker",
                message=f"{labels.counted(len(waiting), 'job')} waiting and the worker takes none",
                since=oldest,
                link="/jobs",
            )
        )
    today = now.date()
    for table, ahead in MAINTENANCE_AHEAD.items():
        horizon = horizons.get(table)
        if horizon is None:
            #
            # No partition at all: the maintenance has never run here, and
            # every sample the poller takes is refused for want of one. The
            # check said nothing, since it compared a date it did not have
            # (review 2026-10-22, 3-2).
            #
            items.append(
                Item(
                    kind="manager",
                    severity="critical",
                    cluster=None,
                    subject="retention",
                    message=f"the nightly maintenance (haprion-retention) has never run: {table} has no partitions;"
                    " see journalctl -u haprion-retention.service",
                    since=None,
                    link="/",
                )
            )
            break
        if horizon < today + timedelta(days=ahead - 1):
            last_run = horizon - timedelta(days=ahead)
            items.append(
                Item(
                    kind="manager",
                    severity="warning",
                    cluster=None,
                    subject="retention",
                    message="the nightly maintenance (haprion-retention) has not run;"
                    " see journalctl -u haprion-retention.service; last run",
                    since=datetime.combine(last_run, datetime.min.time(), UTC),
                    link="/",
                )
            )
            break
    #
    # A run that extended the partitions and then failed left the horizon
    # fresh (review 26-10-24, 05-09): when the last whole run finished says it.
    # One row about the maintenance, the horizon's first.
    #
    if (
        maintained_at is not None
        and now - maintained_at > MAINTENANCE_UNFINISHED
        and not any(item.subject == "retention" for item in items)
    ):
        items.append(
            Item(
                kind="manager",
                severity="warning",
                cluster=None,
                subject="retention",
                message="the nightly maintenance (haprion-retention) has not finished;"
                " see journalctl -u haprion-retention.service; last finished",
                since=maintained_at,
                link="/",
            )
        )
    return items


#
# The rows a publish or a deploy of the cluster puts right, and whether a job
# is one that does. Read before the job has ended and after.
#
PUBLISHED_AWAY = frozenset({"regeneration", "handwritten"})
DEPLOYED_AWAY = frozenset({"haproxy_branch"})


def being_put_right(
    rows: Iterable[Job], *, catching_up: Collection[str], writes: bool
) -> dict[tuple[str, str], jobs_module.InFlight]:
    """What is already being done about a row, by its kind and cluster (26-12-25).

    A row stands until the poller has read what the job did, so *Publish &
    deploy to apply the update* kept its buttons all through the publish that
    applied it, and somebody with several clusters could not tell which they
    had pressed. The row stays and its buttons give way to the job's badge, as
    the cluster card's do; the job that fails gives them back.

    A job that worked counts until its cluster has been read (`catching_up`):
    the row is then older than the job, and its buttons would offer what was
    just done. Only a cluster's newest job is asked, since one runs at a time,
    and only one that puts the row right: a backup changes nothing about it.
    """

    under_way: dict[tuple[str, str], jobs_module.InFlight] = {}
    seen: set[str] = set()
    for job in rows:
        if job.cluster is None or job.cluster in seen:
            continue
        seen.add(job.cluster)
        if job.state in {"pending", "running"}:
            publishes, deploys = job.operation == "changes_publish", jobs_module.deploys(job)
            state = jobs_module.busy_with(job, writes=writes)
        elif job.cluster in catching_up:
            publishes = job.operation == "changes_publish" and jobs_module.published(job)
            deploys = jobs_module.deployed(job)
            state = jobs_module.InFlight("Reading the nodes")
        else:
            continue
        kinds = (PUBLISHED_AWAY if publishes else frozenset()) | (
            DEPLOYED_AWAY if deploys else frozenset()
        )
        under_way.update({(kind, job.cluster): state for kind in kinds})
    return under_way


def unacknowledged(
    items: Iterable[Item], acknowledged: set[tuple[str, str, str, str, str]]
) -> tuple[list[Item], set[tuple[str, str, str, str, str]]]:
    """The rows nobody has acknowledged, and the acknowledgements whose row has gone (B299).

    An acknowledgement lasts as long as its row: when what the row says is put
    right, or a later run of a job's operation works, the row goes, and so
    does the acknowledgement - the same trouble coming back is a row again.

    A row that cannot be acknowledged is shown whatever is stored, and an
    acknowledgement of it from an earlier release is among those to forget.
    """

    listed = list(items)
    held = {item.key for item in listed if item.acknowledgeable} & acknowledged
    return [item for item in listed if item.key not in held], acknowledged - held


#
# The rows one publish and deploy of a cluster puts right, the one that asks
# for all of it first.
#
ONE_PUBLISH = ("handwritten", "regeneration", "haproxy_branch")


def without_covered(items: Iterable[Item]) -> list[Item]:
    """The rows without those another row of the same cluster already asks for.

    Files changed by hand are published first and the publish applies the
    update in the same version, and the deploy after either moves HAProxy, so
    two rows asked for one thing (26-12-24). What it could not apply is a row
    again after it. Asked of the rows left when the acknowledged ones are gone:
    an acknowledged row asks for nothing, and hid that an upgrade was waiting
    for its deploy (26-12-27).
    """

    listed = list(items)
    first: dict[str | None, str] = {}
    for kind in ONE_PUBLISH:
        for item in listed:
            if item.kind == kind:
                first.setdefault(item.cluster, kind)
    return [
        item for item in listed if item.kind not in ONE_PUBLISH or first[item.cluster] == item.kind
    ]


#
# The kinds of row a cluster's status reading makes, and so the acknowledgements
# that only a whole, fresh reading can say are done with (review 2026-10-30, E2).
#
READ_PER_CLUSTER = frozenset({"cluster", "service", "haproxy_branch"})
READ_PER_NODE = frozenset(
    {"node", "preparation", "node_package", "host_name", "forwarding", "traffic_stream", "dns_tcp"}
)
#
# Made from the cluster's objects reading.
#
READ_PER_OBJECTS = frozenset({"waf", "patch_exception", "waf_log_only"})


def held_through_gaps(
    gone: set[tuple[str, str, str, str, str]],
    status_rows: Iterable[Any],
    *,
    now: datetime,
    stale_after: timedelta,
    certificates_read: bool,
    regeneration_rows: Iterable[Any],
    handwritten_rows: Iterable[Any] = (),
    object_rows: Iterable[Any] = (),
) -> set[tuple[str, str, str, str, str]]:
    """Of the acknowledgements whose row is not listed, those it is right to forget.

    A row made from a cluster's status reading is not listed while the reading
    is old, failed or missing the node, and then it has not gone - it could not
    be told. Its acknowledgement stays until a whole, fresh reading leaves the
    row out. The same holds for the certificates, which come from the manager's
    reading (`certificates_read`: it answered), and for a cluster's
    regeneration row, which comes from that cluster's own reading (D11-04), and
    for its handwritten row (B529). A row about an object's WAF waits for the
    reading of the cluster's objects.
    """

    rows = {row.cluster: row for row in status_rows}
    regenerated = {row.cluster: row for row in regeneration_rows}
    handwritten = {row.cluster: row for row in handwritten_rows}
    objects_read = {row.cluster: row for row in object_rows}
    forget: set[tuple[str, str, str, str, str]] = set()
    for key in gone:
        kind, cluster, named = key[:3]
        if kind == "certificate" and not certificates_read:
            continue
        if kind in ("regeneration", "handwritten"):
            reading = (regenerated if kind == "regeneration" else handwritten).get(cluster)
            if reading is None or reading.outcome != "done":
                continue
            forget.add(key)
            continue
        if kind in READ_PER_OBJECTS:
            reading = objects_read.get(cluster)
            if reading is None or (reading.outcome == "done" and not reading.poll_error):
                forget.add(key)
            continue
        row = rows.get(cluster)
        if kind not in READ_PER_CLUSTER | READ_PER_NODE or row is None:
            forget.add(key)
            continue
        result = row.result if isinstance(getattr(row, "result", None), Mapping) else {}
        unread = bool(row.poll_error) or now - row.observed_at > stale_after
        if kind in READ_PER_CLUSTER:
            if unread or row.outcome != "done":
                continue
        else:
            nodes = {
                str(entry.get("name")): entry
                for entry in result.get("nodes") or ()
                if isinstance(entry, Mapping)
            }
            entry = nodes.get(named.partition(RECEIVER_ARROW)[0])
            if unread or (
                entry is not None and not (entry.get("reachable") and entry.get("status_ok"))
            ):
                continue
            if entry is None and row.outcome != "done":
                continue
        forget.add(key)
    return forget


def build_attention(
    items: Iterable[Item],
    *,
    status_age: Mapping[str, int | None],
    stale_after_seconds: int,
    list_age: int | None = None,
    now: datetime | None = None,
) -> Attention:
    """The list, worst first and then newest first, and whether the readings are fresh.

    With no cluster there is no status to be old, so the readings are fresh
    while the poller keeps reading the cluster list (`list_age`, seconds) - a
    new installation is not down until its first cluster (26-10-24).
    """

    ordered = sorted(
        items,
        key=lambda item: (
            SEVERITIES.index(item.severity),
            -(item.since.timestamp() if item.since else 0),
            item.cluster or "",
            item.subject,
        ),
    )
    if status_age:
        fresh = all(age is not None and age <= stale_after_seconds for age in status_age.values())
    else:
        fresh = list_age is not None and list_age <= stale_after_seconds
    return Attention(
        generated_at=now or datetime.now(UTC),
        items=tuple(ordered),
        status_age=dict(status_age),
        fresh=fresh,
    )
