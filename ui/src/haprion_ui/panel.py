"""The panel: every cluster as a rack of proxies, *Now*, *Next* or up to three versions back (B641, B643).

One of two permanent ways of working beside the classic pages, and it reads
only. **It decides nothing itself.** Who holds the address, what visitors are
served and whether a deploy goes come from `cluster_state`; what the next
publish leaves from `next_version`; what needs doing from `attention`; what is
accepted from *Protection review*. A shorter way of saying something may never
say less than it: what is not known is said, and a version that could not be
read is never replaced by another one.

*Now* follows the readings by itself. *Next* is somebody's work: the page
(`panel.js`) keeps the rows it shows until the reader asks for the new ones, by
`Row.settings` and `Rack.settings`, and says what has happened meanwhile.

The steps back are counted in each cluster, from the version that runs there,
and are only read: the proxies as that version has them, marked where *Now*
has them otherwise. What is of the moment - lamps, traffic, alarms on a row -
is not drawn there, as it is not of that version.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import partial
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

from haprion.config import CLUSTER_ID
from haprion.deploy_plan import VipState
from haprion.path_test import LONGEST_TARGET
from haprion.proxy_model import NAME

from haprion_ui import db, jobs, moments, panel_proxy, panel_rows, proxies, sorting
from haprion_ui.addresses import order_key
from haprion_ui.attention import Item
from haprion_ui.cluster_state import ClusterState, Served, Source
from haprion_ui.db import BackendRate, Job, ProxyDraft, ReviewAck
from haprion_ui.form_groups import GROUPS
from haprion_ui.history import HistoryClusterView, VersionView
from haprion_ui.objects import ObjectView
from haprion_ui.panel_proxy import Opened, Tool
from haprion_ui.panel_rows import Facts, Mark, Row, Surroundings, Versions, digest

NOW, NEXT = "now", "next"
#
# What the lever says for the versions before the one that runs, farthest first.
#
BACK = tuple(f"-{steps}" for steps in range(db.VERSIONS_BACK, 0, -1))


# - What the address asks for -------------------------------------------------


@dataclass(frozen=True, slots=True)
class Filter:
    key: str
    label: str
    title: str
    #
    # What it is called where an earlier version is shown, and whether it
    # finds anything there at all.
    #
    then: str = ""
    then_title: str = ""
    of_now: bool = False


TROUBLE, WAITING, EVERYONE, UNSHIELDED = "trouble", "waiting", "open", "nowaf"
FILTERS = (
    Filter(
        TROUBLE,
        "With trouble",
        "A server that does not answer, or a row in Needs attention",
        of_now=True,
    ),
    Filter(
        WAITING,
        "Not running yet",
        "Published and not deployed, saved, or a draft",
        then="Differs from Now",
        then_title="What runs has it otherwise, or does not have it, or has it since",
    ),
    Filter(EVERYONE, "Open to everyone", "No addresses are written under Reachable from"),
    Filter(UNSHIELDED, "Without WAF", "Neither the rule set nor virtual patching blocks"),
)
MOST_ASKED = 120


@dataclass(frozen=True, slots=True)
class _Found:
    """A row the filter shows, before it is drawn."""

    tape: str
    name: str
    #
    # What the chosen heading orders it by; None has nothing there and comes last.
    #
    by: Any
    draw: Callable[[], Drawing]


#
# The headings of a rack, each with what it is called over the rows. *Address*
# is what stands on the tape, and the order the rows have otherwise.
#
HEADINGS = {
    "address": "Address",
    "vip": "VIP",
    **{key: GROUPS[key].title for key in panel_rows.MODULES},
    "health": "Health",
}
SORTS = sorting.Table(
    columns=(
        sorting.Column("address", lambda found, _: (found.tape.casefold(), found.name)),
        *(
            sorting.Column(name, lambda found, _: found.by)
            for name in HEADINGS
            if name != "address"
        ),
    ),
    cookie="haprion_ui_panel_sort",
    path="/panel",
)


@dataclass(frozen=True, slots=True)
class Heading:
    name: str
    title: str
    href: str
    sort: str
    arrow: str
    aria: str


@dataclass(frozen=True, slots=True)
class Asked:
    """The time, the filter, the pages and what is open: all of the panel's state, in its address."""

    time: str = NOW
    text: str = ""
    chosen: frozenset[str] = frozenset()
    alarm: str = ""
    pages: Mapping[str, int] | None = None
    #
    # The proxy that is open, by cluster and name, and the path tested on it.
    #
    proxy: tuple[str, str] | None = None
    path: str = ""
    #
    # The row the reader comes back to, as `cluster/name`.
    #
    at: str = ""
    #
    # The heading the rows are ordered by, `-` before it for the other way
    # round; empty where none is chosen.
    #
    sort: str = ""

    @property
    def called(self) -> str:
        return "Next" if self.next else "" if self.back else "Now"

    @property
    def next(self) -> bool:
        return self.time == NEXT

    @property
    def back(self) -> int:
        """How many versions before the one that runs; 0 for *Now* and *Next*."""

        return -int(self.time) if self.time in BACK else 0

    @property
    def filtered(self) -> bool:
        return bool(self.text or self.chosen)

    def query(self) -> list[tuple[str, str]]:
        """What holds whichever proxy is open: the time, the filter, the pages and the alarm."""

        return [
            *([("time", self.time)] if self.time != NOW else []),
            *([("q", self.text)] if self.text else []),
            *(("with", one.key) for one in FILTERS if one.key in self.chosen),
            *(
                (f"{proxies.PAGE_PREFIX}{name}", str(number))
                for name, number in sorted((self.pages or {}).items())
                if number > 1
            ),
            *([("sort", self.sort)] if self.sort else []),
            *([("alarm", self.alarm)] if self.alarm else []),
        ]

    @property
    def address(self) -> str:
        query = [
            *self.query(),
            *([("path", self.path)] if self.path and self.proxy else []),
            *([("at", self.at)] if self.at and not self.proxy else []),
        ]
        page = "/panel/" + "/".join(self.proxy) if self.proxy else "/panel"
        return page + "?" + urlencode(query) if query else page

    def paged(self, cluster: str, page: int) -> str:
        return replace(self, pages={**(self.pages or {}), cluster: page}).address

    @property
    def unfiltered(self) -> str:
        return replace(self, text="", chosen=frozenset(), pages=None).address

    @property
    def ordered(self) -> str:
        return self.sort or SORTS.default

    @property
    def headings(self) -> dict[str, Heading]:
        """Each with the order a click on it gives, from the first page."""

        return {
            name: Heading(
                name,
                HEADINGS[name],
                replace(self, sort=link.sort, pages=None, at="").address,
                link.sort,
                link.arrow,
                link.aria,
            )
            for name, link in SORTS.links(self.ordered).items()
        }

    def opens(self, cluster: str, name: str) -> str:
        """One proxy, with the way back to where the reader is now."""

        return replace(self, proxy=(cluster, name), path="", at="", alarm="").address

    def leads_back(self, cluster: str, name: str) -> str:
        """Where the editor, opened from here, leads back to: the open proxy, or its row."""

        if self.proxy:
            return replace(self, alarm="").address
        return replace(self, at=f"{cluster}/{name}", alarm="").address

    @property
    def rack(self) -> str:
        """The rack an open proxy was opened from, at its row."""

        at = "/".join(self.proxy) if self.proxy else self.at
        return replace(self, proxy=None, path="", at=at).address


def asked(query: Iterable[tuple[str, str]], proxy: tuple[str, str] | None = None) -> Asked:
    pairs = list(query)
    said = dict(pairs)
    known = {one.key for one in FILTERS}
    at = said.get("at", "")
    time = next((one for one in (NEXT, *BACK) if one == said.get("time")), NOW)
    if time in BACK:
        known -= {one.key for one in FILTERS if one.of_now}
    return Asked(
        time=time,
        text=" ".join(said.get("q", "")[:MOST_ASKED].split()),
        chosen=frozenset(value for key, value in pairs if key == "with" and value in known),
        alarm=said.get("alarm", "") if said.get("alarm") in WINDOW_OF.values() else "",
        pages=proxies.pages_asked(said),
        proxy=proxy,
        path=said.get("path", "")[: LONGEST_TARGET + 1] if proxy else "",
        at=at if _named(at.split("/")) else "",
        sort=said.get("sort", "") if said.get("sort") in SORTS.sorts else "",
    )


def _named(parts: Sequence[str]) -> bool:
    return len(parts) == 2 and bool(CLUSTER_ID.fullmatch(parts[0]) and NAME.fullmatch(parts[1]))


LONGEST_BACK = 8192


def back_to(address: str) -> Asked | None:
    """The page of the panel a form was opened from, or None for anything else.

    It comes in the form's address, so it may be anything at all: it is read as
    the panel reads its own and written anew, and leads nowhere else.
    """

    if len(address) > LONGEST_BACK:
        return None
    try:
        parts = urlsplit(address)
        query = parse_qsl(parts.query)
    except ValueError:
        return None
    if parts.scheme or parts.netloc:
        return None
    if parts.path == "/panel":
        return asked(query)
    where = parts.path.removeprefix("/panel/").split("/")
    if not parts.path.startswith("/panel/") or not _named(where):
        return None
    return asked(query, (where[0], where[1]))


# - The alarms ----------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Window:
    """One of nine windows that never move, and the kinds of *Needs attention* it gathers."""

    key: str
    title: str
    kinds: tuple[str, ...]


WINDOWS = (
    Window("servers", "Servers", ("service", "dns_tcp")),
    Window("certificates", "Certificates", ("certificate",)),
    Window("nodes", "Nodes", ("node", "cluster", "reading", "host_name")),
    Window("jobs", "Jobs", ("job",)),
    Window(
        "updates",
        "Updates",
        ("node_package", "haproxy_branch", "preparation", "regeneration", "handwritten"),
    ),
    Window(
        "waf",
        "WAF and lists",
        ("waf", "patch_exception", "waf_log_only", "blocklist", "virtual_patching"),
    ),
    Window("logs", "Logs", ("logs", "forwarding", "traffic_stream")),
    Window("backups", "Backups", ("backup",)),
    Window("manager", "Manager", ("manager", "api_token")),
)
WINDOW_OF = {kind: window.key for window in WINDOWS for kind in window.kinds}
#
# Where on its proxy's row an item is marked, for the kinds that are one proxy's.
#
MARKED = {
    "service": panel_rows.BACKEND,
    "waf": "waf",
    "patch_exception": "waf",
    "waf_log_only": "waf",
}


@dataclass(frozen=True, slots=True)
class Alarm:
    key: str
    title: str
    items: tuple[Item, ...]

    @property
    def tone(self) -> str:
        if not self.items:
            return ""
        return "critical" if any(item.severity == "critical" for item in self.items) else "warning"


def alarms(items: Iterable[Item]) -> tuple[Alarm, ...]:
    found: dict[str, list[Item]] = {window.key: [] for window in WINDOWS}
    for item in items:
        found[WINDOW_OF[item.kind]].append(item)
    return tuple(Alarm(window.key, window.title, tuple(found[window.key])) for window in WINDOWS)


def marks_of(
    items: Iterable[Item], cluster: str
) -> tuple[dict[str, list[Mark]], dict[str, list[Mark]]]:
    """This cluster's marks, by proxy and by certificate."""

    by_proxy: dict[str, list[Mark]] = {}
    by_certificate: dict[str, list[Mark]] = {}
    for item in items:
        if item.cluster not in (None, cluster):
            continue
        said = f"{item.subject}: {item.message}"
        if item.kind == "certificate":
            by_certificate.setdefault(item.subject, []).append(Mark("tls", item.severity, said))
        elif item.kind in MARKED and item.cluster == cluster:
            by_proxy.setdefault(item.subject, []).append(
                Mark(MARKED[item.kind], item.severity, item.message)
            )
    return by_proxy, by_certificate


# - One cluster ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Then:
    """An earlier version of a cluster, and its proxies, or why there are none to draw."""

    version: VersionView | None = None
    proxies: tuple[ObjectView, ...] | None = None
    problem: str = ""


def version_before(versions: Sequence[VersionView], state: ClusterState | None, steps: int) -> Then:
    """The version so many steps before the one visitors are served, by its place in the history.

    Not by its number: a history that was started over counts from one again.
    """

    served = state.served if state else None
    if served is None:
        return Then(problem=NOBODY_SAID)
    if served.commit is None:
        return Then(problem=f"{served.node} runs no version yet.")
    if not versions:
        return Then(problem="The version history has not been read yet.")
    commits = [version.expected_commit for version in versions]
    if served.commit not in commits:
        name = version_name(served.version)
        return Then(problem=f"{name}, which runs, is not in the version history.")
    place = commits.index(served.commit) + steps
    return Then(versions[place]) if place < len(versions) else Then(problem=NO_EARLIER)


NOBODY_SAID = "No node has said which version it runs while it held the VIP."
NO_EARLIER = "No earlier version"


@dataclass(frozen=True, slots=True)
class Reading:
    """Everything the panel draws one cluster from, gathered by its page."""

    cluster: str
    #
    # None when the cluster's status has never been read.
    #
    state: ClusterState | None
    stored: tuple[ObjectView, ...] = ()
    head: str | None = None
    #
    # The proxies of the version visitors are served, or None and why.
    #
    running: tuple[ObjectView, ...] | None = None
    running_problem: str = ""
    #
    # The proxies of the other versions some node runs, by commit.
    #
    others: Mapping[str | None, tuple[ObjectView, ...]] = field(default_factory=dict)
    coming: tuple[ObjectView, ...] = ()
    #
    # Why the newest version is not known, while it is not: `stored` and
    # `coming` are then empty, and say nothing about what is taken away.
    #
    unread: str = ""
    #
    # Every saved change and draft, and the drafts as the engine reads them.
    #
    layers: tuple[ProxyDraft, ...] = ()
    drafts: Mapping[str, ObjectView] | None = None
    #
    # What the next publish carries: the saved proxies, the network and the settings.
    #
    waiting: int = 0
    versions: tuple[VersionView, ...] = ()
    #
    # The same as the Versions page has it, and the version stepped back to.
    #
    history: HistoryClusterView | None = None
    then: Then | None = None
    by_hand: tuple[Any, ...] = ()
    groups: frozenset[str] = frozenset()
    recent: tuple[Job, ...] = ()
    #
    # The publish or deploy that failed and that nothing has settled since.
    #
    failed: str = ""
    rates: Mapping[str, BackendRate] | None = None
    #
    # What a publish has changed under somebody's work, by proxy, in words.
    #
    moved: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Chip:
    text: str
    tone: str
    title: str = ""
    # A job that is under way and ends by itself.
    working: bool = False


@dataclass(frozen=True, slots=True)
class Rack:
    cluster: str
    #
    # The version the rack shows and where it is from: strong, then muted.
    #
    version: str
    source: str
    source_title: str
    chips: tuple[Chip, ...]
    deploy: str
    deploy_title: str
    #
    # Where the changes are read and published: the classic pages', this pass.
    #
    action: str
    action_href: str
    action_due: bool
    rows: tuple[Row, ...]
    matching: int
    total: int
    page: int
    pages: int
    problem: str
    #
    # Whether what is drawn is what a node said earlier rather than says now.
    #
    faded: bool
    #
    # For `panel.js`, which compares them between two readings: the newest
    # version and who made it, the node served from and what it runs, the
    # newest job that ended and how, and the settings of every row.
    #
    newest: str
    newest_said: str
    holder: str
    holder_runs: str
    ended: str
    ended_said: str
    ended_well: bool
    settings: str
    #
    # *Next* while the newest version is not known. What stands on the page is then left there.
    #
    unread: bool = False
    #
    # Whether a job runs here: the page asks oftener then.
    #
    busy: bool = False
    #
    # Whether the reader made the newest version themselves.
    #
    newest_mine: bool = False
    #
    # The one proxy that is open, when one is.
    #
    opened: Opened | None = None
    #
    # The earlier version that is drawn, for the Versions page's own buttons,
    # and the job that keeps them from being pressed.
    #
    then: VersionView | None = None
    history: HistoryClusterView | None = None
    job: jobs.InFlight | None = None
    #
    # Where a publish from here leads: to what it leaves, in *Next*.
    #
    publishes_to: str = ""


def version_name(number: int | None) -> str:
    return f"v{number}" if number is not None else "no version"


#
# Cables come in five widths, by order of size: octets or requests a second,
# whichever says more (a dns pool has no octets, a tcp backend no requests).
#
OCTETS = (1_000, 30_000, 1_000_000, 30_000_000)
EVENTS = (0.1, 1, 10, 100)


def level_of(rate: BackendRate) -> int:
    return max(bisect_right(OCTETS, rate.octets), bisect_right(EVENTS, rate.events))


def _levels(reading: Reading) -> dict[str, int]:
    return {name: level_of(rate) for name, rate in (reading.rates or {}).items()}


def _words_of(text: str) -> tuple[str, ...]:
    return tuple(text.casefold().split())


def _uses(view: ObjectView) -> dict[str, str]:
    """What it uses, by the whole name: the network page asks so (`vip:main`)."""

    uses = {f"group:{group}": f"group {group}" for group in view.groups or ()}
    if view.addresses is not None:
        uses[f"vip:{view.addresses.vip_name}"] = f"VIP {view.addresses.vip_name}"
        if view.addresses.source is not None:
            address = view.addresses.source.address
            uses[f"source:{address}"] = f"source {address}"
    return {name.casefold(): said for name, said in uses.items()}


def _found(
    words: Sequence[str],
    view: ObjectView,
    known: Facts | None,
    before: Sequence[tuple[str, ObjectView | None]] = (),
) -> str | None:
    """Where the row was found: empty when it shows it itself, None when it is not a match.

    Every word must be found somewhere; the first one the row does not show is
    the one that is said.
    """

    tape, extra = panel_rows.tape_of(view)
    terms = [
        (f"{tape} {extra} {view.protocol or ''}", ""),
        *((name, name) for name in view.hostnames),
        *((group, f"group {group}") for group in view.groups or ()),
        *(known.terms if known else ((view.name, view.name),)),
    ]
    #
    # A change that is not published yet may take away what is used until it
    # is, and the network page still counts it.
    #
    uses = {
        name: f"{said}, {stage}"
        for stage, layer in before
        if layer
        for name, said in _uses(layer).items()
    } | _uses(view)
    why = ""
    for word in words:
        said = uses.get(word) or next((say for text, say in terms if word in text.casefold()), None)
        if said is None:
            return None
        why = why or said
    return why


@dataclass(frozen=True, slots=True)
class _Entry:
    """One name on the rack, before it is known whether the filter shows it."""

    view: ObjectView
    running: ObjectView | None
    coming: ObjectView | None
    draft: ObjectView | None
    removes: bool
    #
    # Whether the earlier version that is shown does not have it.
    #
    absent: bool = False


def _entries_then(reading: Reading, then: Then, alone: str | None) -> list[_Entry]:
    """What an earlier version has, and what only the running one does, said not to be there."""

    if then.proxies is None:
        return []
    had = {view.name: view for view in then.proxies}
    running = {view.name: view for view in reading.running or ()}
    return [
        _Entry(
            had.get(name) or running[name], running.get(name), None, None, False, name not in had
        )
        for name in {**had, **running}
        #
        # Open on its own there is nothing of it to draw, and the page says so.
        #
        if alone is None or name in had
    ]


def _entries(reading: Reading, *, following: bool) -> list[_Entry]:
    #
    # *Now* is what runs, and nothing else; *Next* is what comes, with what is
    # taken away still there and said to go.
    #
    running = {view.name: view for view in reading.running or ()}
    coming = {view.name: view for view in reading.coming}
    if following and reading.unread:
        return []
    drafts = reading.drafts or {}
    removes = {row.object_id for row in reading.layers if row.stage == db.DRAFT and row.deleted}
    found = []
    for name in {**running, **coming, **drafts} if following else running:
        draft = drafts.get(name)
        view = (draft or coming.get(name) or running.get(name)) if following else running[name]
        if view is not None:
            found.append(_Entry(view, running.get(name), coming.get(name), draft, name in removes))
    return found


def _differs(entry: _Entry, *, read: bool, groups: frozenset[str]) -> bool:
    """Whether what runs is not what the earlier version had."""

    if not read:
        return False
    if entry.absent or entry.running is None:
        return True
    return not panel_rows.alike(entry.view, entry.running, groups)


def _waits(entry: _Entry, *, read: bool, groups: frozenset[str]) -> bool:
    if entry.draft is not None or entry.removes:
        return True
    if not read:
        return False
    if entry.running is None or entry.coming is None:
        return True
    return not panel_rows.alike(entry.running, entry.coming, groups)


@dataclass(frozen=True, slots=True)
class Drawing:
    """A row, and the same proxy at full length for the page that has it open."""

    row: Row
    opened: Opened | None = None


def rack(
    reading: Reading,
    asked: Asked,
    *,
    items: Sequence[Item] = (),
    accepted: Mapping[tuple[str, str], ReviewAck] | None = None,
    editable: bool = False,
    writes: bool = False,
    waf_offered: bool = True,
    patching_offered: bool = True,
    reader: str = "",
    tools: Sequence[Tool] = (),
) -> Rack:
    state, following = reading.state, asked.next
    then = (reading.then or Then(problem=NOT_ASKED)) if asked.back else None
    if then is not None:
        #
        # An acceptance is of the proxy and not of a version: it stands for the
        # gaps it covers here too, or the same gap would look like a difference.
        #
        items, editable = (), False
    served = state.served if state else None
    read = reading.running is not None
    entries_by_node = {
        entry.get("name"): entry
        for entry in (state.result.get("nodes") if state else None) or ()
        if isinstance(entry, Mapping)
    }
    reports = tuple(
        panel_rows.node_report(entries_by_node[node.name])
        for node in (state.nodes if state else ())
        if node.answered and served is not None and node.commit == served.commit
    )
    around = Surroundings(
        cluster=reading.cluster,
        next=following,
        then=(then.version.version if then.version else "—") if then else "",
        editable=editable,
        waf_offered=waf_offered,
        patching_offered=patching_offered,
        running_read=read,
        groups=reading.groups,
        reports=reports,
        levels=_levels(reading),
        opens=partial(asked.opens, reading.cluster),
        back=partial(asked.leads_back, reading.cluster),
        time="" if asked.time == NOW else asked.time,
    )
    by_proxy, by_certificate = marks_of(items, reading.cluster)
    newest = {view.name: view for view in reading.stored}
    #
    # What each node on another version than the one served has, where that
    # version could be read; the chip says that it differs either way.
    #
    apart = [
        (node.name, {view.name: view for view in reading.others[node.commit]})
        for node in (state.differing if state and then is None else ())
        if node.answered and node.commit in reading.others
    ]
    saved = [row for row in reading.layers if row.stage == db.SAVED]
    #
    # Whose work each proxy's top layer is: the draft's, over a saved change.
    #
    tops = {
        row.object_id: row for row in sorted(reading.layers, key=lambda row: row.stage == db.DRAFT)
    }
    renamed = {row.replaces: row.object_id for row in saved if row.replaces and not row.deleted}
    linked = {*newest, *tops}
    words = _words_of("" if asked.proxy else asked.text)
    #
    # A cluster is named whole (`cluster:alpha`), and the other racks then find nothing.
    #
    named = {word for word in words if word.startswith("cluster:")}
    here = named <= {f"cluster:{reading.cluster.casefold()}"}
    words = tuple(word for word in words if word not in named)
    filters = frozenset[str]() if asked.proxy else asked.chosen

    def marks(view: ObjectView) -> tuple[Mark, ...]:
        known = around.facts(view)
        own = by_certificate.get(known.certificate, []) if known and known.certificate else []
        return (*by_proxy.get(view.name, ()), *own)

    def others(view: ObjectView) -> list[tuple[str, ObjectView | None]]:
        found = [(node, has.get(view.name)) for node, has in apart]
        return [
            (node, other)
            for node, other in found
            if other is None or not panel_rows.alike(view, other, reading.groups)
        ]

    def drawn(entry: _Entry, why: str, *, open_: bool = False) -> Drawing:
        name = entry.view.name
        top = tops.get(name) if following else None
        reads = panel_rows.read(
            around,
            Versions(
                shown=entry.view,
                running=entry.running,
                coming=entry.coming if following else entry.running,
                draft=entry.draft if following else None,
                draft_removes=entry.removes and following,
                edited=None if then else entry.draft or entry.coming,
                absent=entry.absent,
            ),
            linked=name in linked,
        )
        acceptance = (accepted or {}).get((reading.cluster, name))
        own, apart_from = marks(entry.view), [] if following else others(entry.view)
        row = panel_rows.build(
            around,
            reads,
            renamed_to=renamed.get(name, ""),
            accepted=acceptance,
            marks=own,
            differs=[node for node, _other in apart_from],
            by=f"{top.updated_by} {moments.moment(top.updated_at)}" if top else "",
            mine=top is not None and top.updated_by == reader,
            why=why,
        )
        if not open_:
            return Drawing(row)
        return Drawing(
            row,
            panel_proxy.opened(
                around,
                reads,
                row,
                accepted=acceptance,
                marks=own,
                others=apart_from,
                stored=newest.get(name),
                moved=reading.moved.get(name, "") if following else "",
                path=asked.path,
                tools=tools,
            ),
        )

    def troubled(entry: _Entry) -> bool:
        if marks(entry.view):
            return True
        return any(lamp.state in ("down", "part") for lamp in drawn(entry, "").row.lamps)

    def chosen(entry: _Entry) -> bool:
        known = around.facts(entry.view)
        return all(
            (
                TROUBLE not in filters or troubled(entry),
                WAITING not in filters
                or (_differs if then else _waits)(entry, read=read, groups=reading.groups),
                EVERYONE not in filters or bool(known and known.everyone),
                UNSHIELDED not in filters or bool(known and known.unshielded),
            )
        )

    alone = asked.proxy[1] if asked.proxy else None
    entries = [
        entry
        for entry in (
            _entries_then(reading, then, alone) if then else _entries(reading, following=following)
        )
        if alone is None or entry.view.name == alone
    ]
    by_hand = [
        proxy for proxy in (() if then else reading.by_hand) if alone is None or proxy.name == alone
    ]
    column = asked.ordered.lstrip("-")

    def ordering(entry: _Entry) -> Any:
        """By what the row shows under the chosen heading."""

        view = entry.view
        if alone is not None or column == SORTS.default:
            return None
        if column == "vip":
            return order_key(view.addresses.vip.shown) if view.addresses else None
        if column == "health":
            return panel_rows.servers_stand(around, view, entry.running)
        leaves = following and entry.coming is None and entry.draft is None
        return None if entry.absent or leaves else panel_rows.part_stands(around, view, column)

    matching: list[_Found] = []
    for entry in entries:
        why: str | None = ""
        if words:
            before = (
                (("saved", entry.coming), ("published", newest.get(entry.view.name)))
                if following
                else ()
            )
            why = _found(words, entry.view, around.facts(entry.view), before)
        if not here or why is None or (filters and not chosen(entry)):
            continue
        matching.append(
            _Found(
                panel_rows.tape_of(entry.view)[0],
                entry.view.name,
                ordering(entry),
                partial(drawn, entry, why, open_=alone is not None),
            )
        )
    for proxy in by_hand:
        row = panel_rows.by_hand(
            proxy.name,
            hostnames=proxy.hostnames,
            protocol=proxy.protocol,
            ports=proxy.ports,
            backends=proxy.backends,
            page=around.page(proxy.name),
            marks=by_proxy.get(proxy.name, ()),
        )
        said = " ".join((proxy.name, *proxy.hostnames, *proxy.backends, proxy.protocol)).casefold()
        #
        # Nothing here has judged it, so only trouble finds it among the filters.
        #
        if (
            here
            and all(word in said for word in words)
            and (not filters or (filters == {TROUBLE} and row.marks))
        ):
            matching.append(_Found(row.tape, row.name, None, partial(Drawing, row)))
    matching = SORTS.ordered(matching, asked.ordered)
    pages = max(1, -(-len(matching) // proxies.PAGE_SIZE))
    page = min((asked.pages or {}).get(reading.cluster, 1), pages)
    start = (page - 1) * proxies.PAGE_SIZE
    drawings = [one.draw() for one in matching[start : start + proxies.PAGE_SIZE]]
    latest = next(
        (one for one in reading.versions if reading.head and one.expected_commit == reading.head),
        None,
    )
    version, source, source_title = (
        _source_then(then, served, asked.back)
        if then
        else _source(reading, served, latest, following=following)
    )
    ended, ended_said, ended_well = _ended(reading.recent)
    deploy, deploy_title = ("", "") if then else deploy_said(state)
    action, action_href, due = _action(reading, latest, editable=editable, writes=writes)
    return Rack(
        cluster=reading.cluster,
        version=version,
        source=source,
        source_title=source_title,
        chips=_chips_then(reading, then)
        if then
        else _chips(reading, served, following=following, writes=writes),
        deploy=deploy,
        deploy_title=deploy_title,
        action=action if following else "",
        action_href=action_href,
        action_due=due,
        rows=tuple(one.row for one in drawings),
        matching=len(matching),
        total=len(entries) + len(by_hand),
        page=page,
        pages=pages,
        problem=_problem_then(reading, then, alone=alone, there=bool(drawings))
        if then
        else _problem(reading, following=following, alone=alone, there=bool(drawings)),
        faded=then is None and (served is None or not served.current),
        newest=reading.head or "",
        newest_said=_made(latest),
        newest_mine=latest is not None and latest.requested_by == reader,
        opened=drawings[0].opened if alone is not None and drawings else None,
        holder=served.node if served and served.current else "",
        holder_runs=version_name(served.version) if served else "",
        ended=ended,
        ended_said=ended_said,
        ended_well=ended_well,
        busy=reading.cluster in jobs.in_flight(reading.recent, writes=writes),
        unread=following and bool(reading.unread),
        settings=digest(
            *sorted(
                f"{e.view.name}\0{digest(e.view.document, *panel_rows.reached(e.view))}"
                for e in entries
            )
        ),
        then=then.version if then else None,
        history=reading.history,
        job=jobs.in_flight(reading.recent, writes=writes).get(reading.cluster),
        publishes_to=replace(asked, time=NEXT, path="", alarm="").address,
    )


def _problem(reading: Reading, *, following: bool, alone: str | None, there: bool) -> str:
    """Why there is no proxy to draw, where it is not only that none matches."""

    if not following and reading.running is None:
        return reading.running_problem
    if following and reading.unread:
        return f"{UNREAD}: {reading.unread}"
    if alone is None or there:
        return ""
    known = {view.name for view in (*reading.stored, *reading.coming)} | {*(reading.drafts or {})}
    return "Not running yet. It comes in Next." if alone in known else NO_SUCH


def _problem_then(reading: Reading, then: Then, *, alone: str | None, there: bool) -> str:
    if then.proxies is None or then.version is None:
        return then.problem
    if alone is None or there:
        return ""
    later = any(view.name == alone for view in reading.running or ())
    return f"Not in {then.version.version}." + (" It was added later." if later else "")


NOT_ASKED = "The earlier version was not read."
UNREAD = "The newest version could not be read"
NO_SUCH = "There is no proxy of this name."


def _made(version: VersionView | None) -> str:
    if version is None:
        return "A new version"
    who = "" if version.requested_by == "—" else f" by {version.requested_by}"
    return f"{version.version}, published{who} {version.date}"


def _source(
    reading: Reading, served: Served | None, latest: VersionView | None, *, following: bool
) -> tuple[str, str, str]:
    """The version drawn, where it is known from, and the same in full."""

    if following:
        waiting = f"+ {reading.waiting} saved" if reading.waiting else ""
        if served is not None and served.commit is not None and served.commit == reading.head:
            same = version_name(served.version)
            return (same if waiting else f"Same as {same}"), waiting, "What the next publish leaves"
        if reading.unread:
            return "Not known", waiting, reading.unread
        if latest is None:
            return "Newest version", waiting, "The version history has not come to it yet"
        words = "published, not deployed" if latest.published else "not published"
        return f"{latest.version} {words}", waiting, "The newest version, and what is saved over it"
    if served is None:
        return "Not known", "no node has said that it held the VIP", ""
    at = moments.moment(served.said_at) if served.said_at else ""
    said = {
        Source.HOLDER: "VIP owner" if served.current else f"VIP owner {at}",
        Source.ONE_HOLDER: f"one of {len(reading.state.owners) if reading.state else 2} VIP owners",
        Source.LAST_HOLDER: f"last known VIP owner, {at}",
    }[served.source]
    return (
        version_name(served.version),
        f"· {served.node} · {said}",
        f"{served.node} said so {at}".strip(),
    )


def _source_then(then: Then, served: Served | None, steps: int) -> tuple[str, str, str]:
    version = then.version
    if version is None or served is None:
        return "" if then.problem == NO_EARLIER else "Not known", "", ""
    said = (version.date, version.requested_by, version.written_comment)
    away = f"{steps} version{'s' if steps != 1 else ''} before {version_name(served.version)}"
    return (
        version.version,
        "".join(f" · {one}" for one in said if one and one != "—").strip(),
        f"{away}, which {served.node} runs",
    )


def _chips_then(reading: Reading, then: Then) -> tuple[Chip, ...]:
    """What the rack cannot show of an earlier version."""

    if then.proxies is None:
        return ()
    chips = []
    if reading.running is None:
        chips.append(Chip("What differs is not known", "warning", reading.running_problem))
    if count := len(reading.by_hand):
        chips.append(
            Chip(
                f"{count} written by hand not shown",
                "neutral",
                "What is written by hand is only read of the newest version",
            )
        )
    return tuple(chips)


def _chips(
    reading: Reading, served: Served | None, *, following: bool, writes: bool
) -> tuple[Chip, ...]:
    state = reading.state
    if state is None or state.vip_state is None:
        chips = [Chip("Nodes not read", "critical", "The poller has no status for this cluster")]
    else:
        unsaid = [node.name for node in state.nodes if node.answered and node.holds_vip is None]
        chips = {
            VipState.SINGLE_OWNER: [],
            VipState.SPLIT_BRAIN: [
                Chip(state.vip_words, "critical", f"{', '.join(state.owners)} each hold the VIP")
            ],
            VipState.INCOMPLETE: [
                Chip(
                    f"{state.vip_words}: {', '.join(state.silent)}",
                    "critical",
                    "Gave no usable status, so what it runs and holds is not known",
                )
            ],
            VipState.UNKNOWN: [
                Chip(
                    "VIP owner unknown",
                    "critical",
                    f"Every node answered, but {', '.join(unsaid)} could not say whether it holds"
                    " the VIP",
                )
            ],
            VipState.NO_OWNER: [Chip("No node has the VIP", "critical", "The address is down")],
        }[state.vip_state]
    if state is not None and state.stale:
        chips.append(Chip("Stale data", "warning", "The poller has not read the cluster lately"))
    busy = jobs.in_flight(reading.recent, writes=writes).get(reading.cluster)
    if busy is not None:
        tone = "neutral" if busy.working else "warning"
        chips.append(Chip(busy.label, tone, busy.not_finishing or "", busy.working))
    elif reading.failed:
        chips.append(Chip(reading.failed, "critical", "See Events"))
    if served is not None and state is not None:
        for node in state.differing:
            words = "runs" if node.answered else "last ran"
            tone = "neutral" if busy is not None or not node.answered else "warning"
            chips.append(Chip(f"{node.name} {words} {version_name(node.version)}", tone))
    if following and reading.unread:
        chips.append(Chip("Newest version not read", "warning", reading.unread))
    elif following and reading.running is None:
        chips.append(Chip("What differs is not known", "warning", reading.running_problem))
    return tuple(chips)


def deploy_said(state: ClusterState | None) -> tuple[str, str]:
    """What a deploy would meet now, by its own rule; nothing where it just goes."""

    if state is None:
        return "", ""
    outlook = state.outlook
    if outlook.blocked:
        beyond = "Only the command line goes past it" if outlook.overridable else ""
        return f"Deploy blocked: {outlook.blocked.partition(';')[0]}", beyond or outlook.blocked
    if outlook.skipped:
        reached = ", ".join(node.name for node in state.nodes if node.name not in outlook.skipped)
        return f"A deploy reaches only {reached}", " · ".join(outlook.warnings)
    return (outlook.warnings[0] if outlook.warnings else ""), " · ".join(outlook.warnings)


def _changes(cluster: str) -> str:
    return f"/changes?{urlencode({'cluster': cluster})}"


def _action(
    reading: Reading, latest: VersionView | None, *, editable: bool, writes: bool
) -> tuple[str, str, bool]:
    """The one thing to do next, in the words of what goes out."""

    if reading.waiting:
        return f"Review {reading.waiting}", _changes(reading.cluster), True
    if reading.cluster in jobs.in_flight(reading.recent, writes=writes):
        return "", "", False
    behind = reading.state is not None and reading.state.behind(reading.head)
    if editable and behind and latest is not None and latest.published:
        return f"Deploy {latest.version}", _changes(reading.cluster), True
    return "", "", False


def _ended(recent: Sequence[Job]) -> tuple[str, str, bool]:
    """The newest publish or deploy that ended, how, and whether it did what was asked: said once, when it changes."""

    job = next(
        (
            job
            for job in recent
            if jobs.ran(job) and jobs.ending_step(job) in jobs.CONFIGURATION_STEPS
        ),
        None,
    )
    if job is None:
        return "", "", False
    if job.state != "done":
        return str(job.id), jobs.failure_label(job), False
    names = jobs.action_names(job)
    label = names[0] if names else jobs.OPERATION_LABELS.get(job.operation, job.operation)
    return str(job.id), f"{label}: done", True


@dataclass(frozen=True, slots=True)
class Panel:
    asked: Asked
    alarms: tuple[Alarm, ...]
    racks: tuple[Rack, ...]
    filters: tuple[Filter, ...]

    @property
    def total(self) -> int:
        return sum(rack.total for rack in self.racks)

    @property
    def matching(self) -> int:
        return sum(rack.matching for rack in self.racks)

    @property
    def counted(self) -> str:
        said = f"{self.matching} of {self.total}" if self.asked.filtered else str(self.total)
        return f"{said} {'proxy' if self.total == 1 else 'proxies'}"
