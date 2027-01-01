"""The proxy form from reading to saving: the editor's state, page and submissions (K01, review 2026-10-28).

The form reads an object as its saved layers show it over what was published,
draws the editor, and saves a draft, a change for the next publish, a removal
or an advanced block - each fenced on the reading it was drawn from, so a
second tab's newer work is kept rather than written away.
"""

from __future__ import annotations

import contextlib
import logging
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import urlencode
from uuid import uuid4

from fastapi import HTTPException, Request, Response
from fastapi.responses import (
    PlainTextResponse,
    RedirectResponse,
)
from haprion import (
    check_policy,
    crs,
    dnsdist_config,
    own_listener,
    proxy_model,
    resolve_socket,
    rule_order,
    server_names,
    status_collect,
    waf_scope,
)
from haprion.cluster_settings import NOTHING as NO_SETTINGS
from haprion.config import CLUSTER_ID, DEFAULT_ABUSE_WINDOW, ConfigError
from haprion.digits import is_digits
from haprion.generate import pool_backends
from haprion.path_lists import Patterns
from haprion.proxy_model import (
    DEFAULT_DNS_FALL,
    DEFAULT_DNS_INTERVAL,
    DEFAULT_DNS_RISE,
    DEFAULT_DOWN_INTERVAL,
    DEFAULT_FALL,
    DEFAULT_FAST_INTERVAL,
    DEFAULT_INTERVAL,
    DEFAULT_RISE,
    SENDERS_ADDRESS,
    ModelError,
    load_proxy,
    load_written,
)
from pydantic import ValidationError

from haprion_ui import (
    advanced_dialog,
    auth,
    block_trial,
    blocked,
    blocklist_form,
    certificates,
    db,
    features,
    form_groups,
    health,
    history,
    http01_page,
    metrics,
    network,
    objects,
    panel,
    view_choice,
    waf,
)
from haprion_ui import editor as editor_module
from haprion_ui import preview as preview_module
from haprion_ui import probe as probe_module
from haprion_ui.access import client_address, current_session, forbidden_page
from haprion_ui.cluster_identity import accent_index
from haprion_ui.cluster_settings_page import FormProblem
from haprion_ui.config import Config
from haprion_ui.own_pages import own_page
from haprion_ui.reading import (
    CERTIFICATE_SOURCE,
    HISTORY_SOURCE,
    INVENTORY_SOURCE,
    NETWORK_SOURCE,
    OBJECTS_SOURCE,
    SETTINGS_SOURCE,
    STATUS_SOURCE,
    read_manager_certificates,
    read_source,
)
from haprion_ui.refusals import refusal_page
from haprion_ui.saved_work import (
    ObjectsReading,
    ObjectWork,
    earlier_document,
    reading_head,
    renamed_from,
    saved_network_rows,
    settled_changes,
    settled_draft,
    settled_work,
    unsettled_drafts,
)
from haprion_ui.templates import TEMPLATES


def earlier_names(
    name: str,
    targets: Mapping[str, metrics.BackendTarget],
    aliases: Mapping[str, Sequence[db.EarlierName]],
) -> list[db.EarlierName]:
    """A backend's earlier names: recorded renames, and the generator's older form of each."""

    found = list(aliases.get(name, ()))
    found += [
        db.EarlierName(older)
        for older, target in targets.items()
        if target.current == name and older != name
    ]
    return found


@dataclass(frozen=True, slots=True)
class EditorState:
    """Everything the editor reads about one cluster before it draws anything.

    Gathered in one place because the page needs four of the poller's sources
    to answer one question, and a route that fetched them inline would read as
    plumbing with a form somewhere inside it. The four are not
    interchangeable: the objects say what is stored, the network and the
    certificates say what may be chosen, and the history says which version an
    edit is being made against.
    """

    cluster: str
    #
    # The commit the stored objects were read at. A draft records it, and a
    # publish refuses if the tree has moved since - so an edit is always made
    # against a base somebody can name.
    #
    commit: str | None
    base_version: int | None
    stored: tuple[objects.ObjectView, ...]
    choices: editor_module.EditorCluster
    available: bool


def _published_servers(
    stored: objects.ObjectView | None, networks: Collection[str], backend: str = ""
) -> list[str]:
    """The server addresses of a pool of the object as published, in their order, or none.

    The first pool's unless `backend` names a further one (B578), found by its
    name: its key is the page's, and the published object has none.
    """

    if stored is None:
        return []
    try:
        fields = preview_module.form_from_document(stored.document, networks=networks)
    except preview_module.Unexpressible:
        return []
    if backend and backend != fields.get("backend"):
        pools = [pool for pool in fields.get("pools", ()) if pool.get("backend") == backend]
        return str(pools[0].get("servers", "")).splitlines() if pools else []
    return str(fields.get("servers", "")).splitlines()


def _recheck(action: str) -> str:
    """The pool *Test health check* was pressed for: "0" for the first, or its key; "" otherwise."""

    head, _, key = action.partition(":")
    if head != "recheck":
        return ""
    return key if is_digits(key, limit=3) and key != "0" else "0"


#
# *Check against recent traffic*, beside the limits it counts.
#
TRY_BLOCK = "try-block"


def block_trial_report(
    request: Request, state: EditorState, fields: dict[str, Any], names: Collection[str]
) -> block_trial.Trial:
    """The traffic log counted against the dynamic block on screen, published or not.

    `names` are the object's as it is published: a rename not published yet
    has its traffic under the old one. Its pools and not its redirects: a
    request that is only sent elsewhere never meets the counter.
    """

    published = [view for view in state.stored if view.name in names]
    try:
        backends = [
            backend
            for view in published
            for backend in pool_backends(proxy_model.load_proxy(view.name, view.document.encode()))
        ]
        proxy = proxy_model.load_proxy(
            str(fields.get("name", "") or "proxy"),
            preview_module.build_document(dict(fields)).encode(),
        )
    except (ValueError, proxy_model.ModelError) as exc:
        return block_trial.Trial(problem=str(exc))
    if published and not backends:
        return block_trial.Trial(
            problem="The published proxy only redirects, and a redirected request is not counted."
        )
    settings = state.choices.settings
    with request.app.state.pool.connection() as connection:
        return block_trial.run(
            connection,
            state.cluster,
            proxy,
            backends,
            state.choices.networks,
            unlogged=bool(settings.not_logged_from),
        )


def pool_view(fields: Mapping[str, Any], key: str) -> dict[str, Any] | None:
    """The form as one further pool would have it: its fields over the object's (B578).

    What the health reading and the probe are given, so each reads a pool the
    way it has always read the first one. None for a key the form has no pool
    under.
    """

    names = preview_module.pool_names(fields)
    pools = [pool for pool in fields.get("pools", ()) if str(pool.get("key", "")) == key]
    if not pools or key not in names:
        return None
    return {**fields, **pools[0], "backend": names[key]}


def _published_check_hostless(stored: objects.ObjectView | None) -> bool:
    """Whether the object as published has an http check that names no Host header."""

    if stored is None:
        return False
    try:
        proxy = load_proxy(stored.name, stored.document.encode())
    except proxy_model.ModelError:
        return False
    return any(
        check.type == "http" and not check.host_header
        for check in check_policy.effective_checks(proxy)
    )


def editor_state(request: Request, config: Config, cluster: str) -> EditorState:
    clusters, object_rows = read_source(request, config, OBJECTS_SOURCE, cluster=cluster)
    if cluster not in clusters:
        raise HTTPException(status_code=404)
    stale_after = config.poller.stale_after
    reading = next((row for row in object_rows if row.cluster == cluster), None)
    result = reading.result if reading is not None and isinstance(reading.result, dict) else {}
    commit = result.get("commit")

    _, network_rows = read_source(
        request, config, NETWORK_SOURCE, cluster=cluster, clusters=clusters
    )
    #
    # The settings the next publish will carry: the saved draft, else the
    # published reading. The challenge takes port 80, which an object is
    # otherwise refused for only at the publish.
    #
    _, settings_rows = read_source(
        request, config, SETTINGS_SOURCE, cluster=cluster, clusters=clusters
    )
    settings_row = next(
        (row for row in settings_rows if row.cluster == cluster and row.outcome == "done"), None
    )
    #
    # Checked against the saved network when there is one (B257): an object
    # saved for a VIP the same publish adds would otherwise be refused for it.
    #
    with request.app.state.pool.connection() as connection:
        network_rows, _saved = saved_network_rows(connection, list(network_rows))
        blocklist_names = blocklist_form.fetched_names(connection)
        saved_path_lists = {
            row.name: Patterns(tuple(row.paths), row.match) for row in db.path_lists(connection)
        }
        saved_settings = settled_changes(
            connection, cluster, {"settings": reading_head(settings_row)}
        ).get("settings")
    settings = NO_SETTINGS
    if settings_row is not None and isinstance(settings_row.result, Mapping):
        with contextlib.suppress(ConfigError, FormProblem):
            settings = http01_page.settings_in_effect(
                settings_row.result, saved_settings.document if saved_settings else None
            )
    described = next(
        (
            view
            for view in network.build_network_overview(
                (cluster,),
                network_rows,
                stale_after=stale_after,
            )
            if view.cluster == cluster
        ),
        None,
    )
    _, certificate_rows = read_source(
        request, config, CERTIFICATE_SOURCE, cluster=cluster, clusters=clusters
    )
    _, inventory_rows = read_source(
        request, config, INVENTORY_SOURCE, cluster=cluster, clusters=clusters
    )
    overview = certificates.build_certificate_overview(
        (cluster,),
        certificate_rows,
        stale_after=stale_after,
        #
        # The CA certificates a pool may verify against are the
        # registry's, which is the manager's own reading (B304).
        #
        manager=read_manager_certificates(request, config),
    )
    held = next((view for view in overview.clusters if view.cluster == cluster), None)
    _, history_rows = read_source(
        request, config, HISTORY_SOURCE, cluster=cluster, clusters=clusters
    )
    released = next(
        (
            version
            for view in history.build_history_overview(
                (cluster,),
                history_rows,
                stale_after=stale_after,
            ).clusters
            if view.cluster == cluster
            for version in view.versions
            if version.published
        ),
        None,
    )
    return EditorState(
        cluster=cluster,
        commit=commit if isinstance(commit, str) and commit else None,
        base_version=released.number if released else None,
        stored=objects.cluster_object_views(reading),
        choices=editor_module.editor_cluster(
            cluster,
            described,
            held,
            editor_module.reservations_from_inventory(
                next(
                    (
                        row.result
                        for row in inventory_rows
                        if row.cluster == cluster and row.outcome == "done"
                    ),
                    None,
                )
            ),
            blocklist_names,
            settings,
            saved_path_lists,
            #
            # Nothing to read where the installation declares no registry: the
            # generator's own rule then applies, as to a registry with no CA.
            #
            authorities_read=overview.registry_state != "unreadable",
        ),
        available=reading is not None and reading.outcome == "done" and not reading.poll_error,
    )


def form_fields(source: str, networks: Collection[str]) -> dict[str, Any]:
    """The editor's fields for a stored or drafted document, as the form holds them.

    Raises `Unexpressible` for a document the form has no field for, and
    `ValidationError` for one whose values the form cannot hold: the editor
    says both when it opens such an object, and the API says them too.
    """

    return editor_module.ObjectForm(
        **_form_defaults(preview_module.form_from_document(source, networks=networks))
    ).fields()


def object_backend(
    status_rows: Iterable[Any],
    state: EditorState,
    stored: objects.ObjectView | None,
    fields: dict[str, Any],
    name: str,
) -> health.BackendHealth:
    """What the nodes say about this object's backend right now.

    Read for the page rather than for the check: it is an observation, not a
    verdict on the document, and an object that has never been deployed
    simply has none.
    """

    return health.backend_health(
        status_rows,
        cluster=state.cluster,
        obj=str(fields.get("name", "")).strip() or name,
        backend=str(fields.get("backend", "")).strip()
        or str(fields.get("name", "")).strip()
        or name,
        #
        # The same address the probe binds, and read the same way. With one set,
        # only the node that carries it can answer for this backend - the other
        # runs the same check against an address it does not have.
        #
        source=probe_module.source_address(fields, editor_module.choices(state.choices)),
        #
        # As written in the form, so the card can say `198.51.100.10:8080`
        # instead of `s1`. The runtime name stays beside it: it is what appears
        # in the logs somebody will read next.
        #
        addresses=str(fields.get("servers", "")).splitlines(),
        deployed=_published_servers(
            stored, state.choices.group_names, str(fields.get("backend", "")).strip()
        ),
        held_only=fields.get("protocol") in SENDERS_ADDRESS,
        hostless_check=_published_check_hostless(stored),
    )


def further_pools(
    status_rows: Iterable[Any],
    state: EditorState,
    stored: objects.ObjectView | None,
    fields: dict[str, Any],
    name: str,
) -> dict[str, health.BackendHealth]:
    """The same for each further pool of the form, by its key (B578)."""

    pools = fields.get("pools", ())
    found: dict[str, health.BackendHealth] = {}
    for pool in pools if isinstance(pools, (list, tuple)) else ():
        if not isinstance(pool, Mapping):
            continue
        key = str(pool.get("key", ""))
        view = pool_view(fields, key)
        if view is not None:
            found[key] = object_backend(status_rows, state, stored, view, name)
    return found


def probe_report(
    state: EditorState, fields: dict[str, Any], backend: health.BackendHealth
) -> probe_module.ProbeReport:
    """The nodes asked to try the check the form describes, right now.

    Against the object as it is written, published or not. A syslog check is
    tried from every node's own address, as keepalived runs it, and shown for
    the node holding the VIP, as the rows above it are (Fas 19b B5).
    """

    report = probe_module.run(
        state.cluster,
        fields,
        editor_module.choices(state.choices),
        backend=backend.backend,
    )
    if fields.get("protocol") in SENDERS_ADDRESS and backend.held_by:
        report = replace(
            report, nodes=tuple(node for node in report.nodes if node.node in backend.held_by)
        )
    return report


def state_reading(state: EditorState) -> ObjectsReading:
    """The editor state's objects cache, as `_reflects` reads it."""

    return ObjectsReading({view.name for view in state.stored}, state.commit)


def unresolved_servers(name: str, document: str) -> list[str]:
    """The pool members' names the manager cannot resolve, as warnings (finding 72).

    Never a refusal: the nodes may resolve what the manager does not, and their
    own check before a release is switched to stays the gate. An object the
    model does not read yet, and a lookup service that cannot be asked, say
    nothing here - the first is said by the check, the second is the
    installation's.
    """

    try:
        proxy = load_proxy(name or "editor", document.encode())
    except proxy_model.ModelError:
        return []
    missing = resolve_socket.unresolved(server_names.names([proxy])) or []
    return [server_names.warning(host) for host in missing]


def own_listener_servers(
    choices: editor_module.EditorCluster,
    name: str,
    document: str,
    backends: Iterable[health.BackendHealth] = (),
) -> list[str]:
    """The servers that are the proxy's own VIP and port, as warnings (26-12-25).

    Never a refusal, and silent where the lookup service cannot be asked, as
    `unresolved_servers`. `backends` are the pools' newest readings: a name
    only some nodes point back is said for those.
    """

    try:
        proxy = load_proxy(name or "editor", document.encode())
    except proxy_model.ModelError:
        return []
    asked = own_listener.names([proxy])
    addresses = resolve_socket.addresses(asked) if asked else {}
    return own_listener.warnings(
        proxy,
        choices.vips,
        choices.default_vip,
        addresses or {},
        _addresses_by_node(proxy, backends) if asked else {},
    )


def _addresses_by_node(
    proxy: proxy_model.Proxy, backends: Iterable[health.BackendHealth]
) -> dict[str, dict[str, str]]:
    """Per server name, the address each node sends to, where the nodes run these servers."""

    found: dict[str, dict[str, str]] = {}
    for reading in backends:
        pool = proxy.backends.get(reading.backend)
        if pool is None or len(reading.addresses) != len(pool.servers):
            continue
        runtime = {
            proxy_model.server_name(index): server.host for index, server in enumerate(pool.servers)
        }
        for node in reading.nodes:
            for member in node.members:
                host = runtime.get(member.server)
                if host is not None and member.address is not None:
                    found.setdefault(host, {})[node.node] = member.address
    return found


def check_tls_mismatches(name: str, document: str) -> list[str]:
    """Where the check and the traffic disagree about TLS on one port (26-11-03).

    A warning beside finding 72's, and kept in the editor after a save the same
    way: the check passing is what hid the failing traffic, so the list is the
    wrong place to find out.
    """

    try:
        proxy = load_proxy(name or "editor", document.encode())
    except proxy_model.ModelError:
        return []
    return check_policy.tls_mismatches(proxy)


def shadowed_rules(name: str, document: str) -> dict[str, str]:
    """Per deny rule that never applies, the earlier rule that denies all it matches (26-12-25)."""

    try:
        proxy = load_proxy(name or "editor", document.encode())
    except proxy_model.ModelError:
        return {}
    return rule_order.shadowed(proxy)


def covered_exceptions(name: str, document: str) -> list[str]:
    """The WAF exceptions another of the object covers, as warnings (B597).

    Never a refusal: an object stored with one reads as before. Said where the
    editor says the rest, and kept after a save the same way, so the person
    sees it before they leave.
    """

    try:
        proxy = load_proxy(name or "editor", document.encode())
    except proxy_model.ModelError:
        return []
    if proxy.waf is None:
        return []
    return waf_scope.coverage_warnings(proxy.name, proxy.waf.exceptions, proxy.waf.patch_exceptions)


def unread_exceptions(name: str, document: str) -> list[str]:
    """The WAF exceptions of the object whose rule does not read their field, as warnings (B605).

    One stored before the check, or after a rule set upgrade, is read as
    before: the editor says that it lets nothing through where it says the
    rest (`covered_exceptions`).
    """

    try:
        proxy = load_proxy(name or "editor", document.encode())
    except proxy_model.ModelError:
        return []
    if proxy.waf is None:
        return []
    return waf_scope.unread_warnings(proxy.name, proxy.waf.exceptions, crs.installed_reads())


#
# What the editor says after a save when there is no card to say it (B330).
#
SAVED_NOTICE = "Saved."
#
# *Duplicate* (B496, 2). What names the original goes - its name, the host
# names it answers for, what it says it is and the servers it sends to - and
# so does its advanced config, which is the original's own HAProxy text. So do
# the WAF's exceptions and large-body paths (26-11-08): each eases the
# engine for traffic somebody looked at on the original, and the copy earns
# its own. The rest is the pattern being copied, the WAF's mode included.
# Nothing ties the copy to the original afterwards.
#
DUPLICATE_NOTICE = (
    "Copied from {name} as it is stored. Name, host names, description, backend names and "
    "servers are empty. "
    "Advanced config and the WAF's exceptions and large-body paths are not copied."
)
DUPLICATE_UNEXPRESSIBLE = (
    "{name} says something the form has no place for, so it cannot be duplicated here."
)
DUPLICATE_EMPTIED = (
    "name",
    "hostnames",
    "description",
    #
    # A backend's name is unique in the cluster (B250): the original's would
    # refuse the copy. Empty, it is the copy's own name (26-12-11).
    #
    "backend",
    "servers",
    "advanced",
    "waf_exceptions",
    "waf_patch_exceptions",
    "waf_large_bodies",
    #
    # Whoever is tuning the original's WAF is not tuning the copy's.
    #
    "waf_log_only_from",
    "waf_log_only_ranges",
)


def duplicated(fields: Mapping[str, object]) -> dict[str, object]:
    """A stored object's form fields as the start of a new one: what names the original emptied."""

    copied = dict(fields)
    for key in DUPLICATE_EMPTIED:
        copied[key] = [] if isinstance(fields.get(key), (list, tuple)) else ""
    #
    # A pool the original's advanced config wrote by hand has no servers in the
    # form; with the text left behind, the copy's pool is the form's again.
    #
    copied["handwritten_pool"] = False
    #
    # Each further pool the same way (B578): its name and servers are the
    # original's, and its name defaults to the copy's.
    #
    pools = fields.get("pools", ())
    copied["pools"] = [
        {**pool, "backend": "", "servers": ""}
        for pool in (pools if isinstance(pools, (list, tuple)) else ())
        if isinstance(pool, Mapping)
    ]
    return copied


def _bench_part(fields: Mapping[str, Any], group: str, field: str, problem: str) -> str:
    """Links name form fields. A refusal names the same thing in the document."""

    if field:
        group = next((key for key, names in form_groups.BLOCKS.items() if field in names), field)
        if field in ("waf_exceptions", "waf_patch_exceptions"):
            group = "waf"
    elif problem:
        head = problem.split(".", 2)[1].partition("[")[0]
        if head == "backends":
            pool = problem.partition(".backends.")[2]
            for key, name in preview_module.pool_names(fields).items():
                if pool == name or pool.startswith(name + "."):
                    return "backend" if key == "0" else f"pool-{key}-backend"
            return "backend"
        group = {
            "allow_from": "access",
            "deny_from": "access",
            "deny_rules": "access",
            "deny_paths": "access",
            "rate_limit": "limits",
            "path_limits": "limits",
            "dynamic_block": "blocking",
            "never_blocked": "access",
            "unavailable": "maintenance",
        }.get(head, head)
        if head in form_groups.BLOCKS["limits"]:
            group = "limits"
    if group.startswith("route:") or group == "routes":
        return "routes" if fields.get("protocol") in ("http", "https") else "frontend"
    if group.startswith("pool-"):
        key = group.split("-", 2)[1]
        if key in preview_module.pool_names(fields) and key != "0":
            return f"pool-{key}-backend"
    if group in form_groups.POOL_BLOCKS:
        return "backend"
    state = form_groups.GROUPS.get(group)
    if state and group != "tls" and fields.get("protocol") in state.protocols.split():
        return group
    return "frontend"


@dataclass(frozen=True)
class Opened:
    """The form as the proxy's stored work fills it in."""

    form: editor_module.ObjectForm
    notice: str = ""
    # What the form has no place for; it is left at its defaults then.
    unexpressible: str = ""


def opened_form(
    state: EditorState,
    work: ObjectWork,
    stored: objects.ObjectView | None,
    cluster: str,
    name: str,
    *,
    copy_from: str = "",
) -> Opened:
    """What the editor opens with: the draft, the saved change or what is published."""

    draft = work.top
    notice = unexpressible = ""
    #
    # A draft is what the person was last working on, so it wins over the
    # stored document - and its absence is what makes an untouched object open
    # as it is written.
    #
    source = draft.yaml if draft is not None and not draft.deleted else None
    source = source or (stored.document if stored is not None else "")
    original = (
        next((view for view in state.stored if view.name == copy_from), None)
        if copy_from and not name
        else None
    )
    if original is not None:
        #
        # The stored version, as the button promises: a draft somebody is
        # still writing on the original is theirs, not a template.
        #
        source = original.document
        notice = DUPLICATE_NOTICE.format(name=original.name)
    elif copy_from and not name:
        notice = f"That proxy is not stored in {cluster}, so nothing was copied."
    if not source:
        #
        # Every blocklist is chosen under Denied for a new object (B496,
        # 13): a list is meant for every site, and taking it out is one
        # click where adding it to each object would be a chore.
        #
        fields = dict(
            preview_module.DEFAULTS,
            **preview_module.NEW_POOL_CHECK,
            name=name,
            deny_from=state.choices.blocklists,
        )
    else:
        try:
            fields = preview_module.form_from_document(source, networks=state.choices.group_names)
        except preview_module.Unexpressible as exc:
            fields = dict(preview_module.DEFAULTS, name=name)
            if original is not None:
                fields.update(preview_module.NEW_POOL_CHECK)
                notice = DUPLICATE_UNEXPRESSIBLE.format(name=original.name)
            else:
                unexpressible = str(exc)
        else:
            if original is not None:
                fields = duplicated(fields)
    try:
        form = editor_module.ObjectForm(
            **_form_defaults(fields),
            saved_revision=str(work.saved.revision) if work.saved is not None else "",
            object_fingerprint=stored_fingerprint(state, work, name)[1],
        )
    except ValidationError as exc:
        #
        # Said when it is opened, as an object the form cannot say is: one
        # it could show and not save was an error page (review 26-10-24,
        # 15-08).
        #
        form = editor_module.ObjectForm(
            **_form_defaults(dict(preview_module.DEFAULTS, name=name)),
            saved_revision=str(work.saved.revision) if work.saved is not None else "",
            object_fingerprint=stored_fingerprint(state, work, name)[1],
        )
        unexpressible = ".".join(str(part) for part in exc.errors()[0]["loc"])
    return Opened(form, notice, unexpressible)


def is_unsaved(fields: Mapping[str, Any], kept: Opened) -> bool:
    """Whether a submitted form, drawn again, says something that is stored nowhere.

    By the document a save would write, before its names are looked up: what is
    written in a field that does not apply is not saved either.
    """

    if kept.unexpressible:
        return True
    before = kept.form.fields()
    if fields == before:
        return False
    try:
        return preview_module.build_document(dict(fields)) != preview_module.build_document(before)
    except ValueError:
        return True


def editor_page(
    request: Request,
    config: Config,
    cluster: str,
    name: str,
    form: editor_module.ObjectForm | None,
    *,
    action: str = "check",
    draft_revision: str = "",
    notice: str = "",
    probe_pool: str | None = None,
    open_group: str = "",
    focus_field: str = "",
    answered: bool = True,
    object_fingerprint: str | None = None,
    copy_from: str = "",
) -> Response:
    """Draw the editor, whether it was reached by a link or by a submission.

    `copy_from` names a stored object a new one starts from (*Duplicate*,
    B496 2): its stored document, never a draft, with what names it emptied.

    One function for both because the page is the same page: a form, what it
    produces, and what is wrong with it. Splitting it would give a submission
    a second chance to disagree with the link about which cluster values it
    was judged against.
    """

    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes:
        #
        # 404 and not 403, for the reason `/operations` gives: an installation
        # that does not do management writes has no editor, and saying
        # "forbidden" would announce one waiting to be switched on.
        #
        return PlainTextResponse("Not found", status_code=404)
    if session.role != "admin":
        return forbidden_page(request, config)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    state = editor_state(request, config, cluster)

    with request.app.state.pool.connection() as connection:
        work = (
            settled_work(connection, cluster, name, state_reading(state)) if name else ObjectWork()
        )
    draft = work.top

    stored = next((view for view in state.stored if view.name == name), None)
    #
    # What the object already had, read under the name it had: a saved rename is the same
    # object (B606), and Check on its page says what Save will say.
    #
    before, before_name = earlier_document(state.stored, work, name)
    unexpressible = ""
    #
    # Whether this page is an answer to a question about the object. Read
    # before `form` is replaced below, because from there on the two are
    # indistinguishable.
    #
    # "Test health" is a submission too, and it is not that question: it asks
    # the nodes about the backend, and a page that answered it with a verdict on
    # the document would be reporting on work the person did not ask about.
    #
    # Counting the log against the block's limits is the same: a question beside it.
    #
    trying_block = form is not None and form.action == TRY_BLOCK
    submitted = form is not None and not _recheck(form.action) and not trying_block and answered
    kept = opened_form(state, work, stored, cluster, name, copy_from=copy_from)
    unsaved = form is not None and is_unsaved(form.fields(), kept)
    if form is None:
        form = kept.form
        notice = kept.notice or notice
        unexpressible = kept.unexpressible
        draft_revision = str(work.draft.revision) if work.draft is not None else ""

    fields = form.fields()
    _, status_rows = read_source(request, config, STATUS_SOURCE)
    backend = object_backend(status_rows, state, stored, fields, name)
    #
    # Only when somebody pressed the button. A page that probed on every open
    # would have every visit reach out to two nodes and to whatever they can
    # connect to, which is a lot of traffic for a page somebody is reading.
    #
    report = probe_report(state, fields, backend) if probe_pool == "0" else None
    #
    # Each further pool's reading, and the probe of the one whose button was
    # pressed (B578). The whole form, as the first pool's test sends it: the
    # object is read as written, and the pool named is the one tried.
    #
    pool_health = further_pools(status_rows, state, stored, fields, name)
    pool_probes = {
        key: probe_report(state, fields, reading)
        for key, reading in pool_health.items()
        if probe_pool == key
    }
    result = editor_module.check(
        fields,
        state.choices,
        others=tuple((view.name, view.document) for view in state.stored),
        stored=before,
        stored_name=before_name,
    )
    dns_form = fields.get("protocol") == "dns"
    #
    # What a publish changed in this object after the work on it was written
    # (0080): shown above the form, and Save says it writes over it.
    #
    moved_under = (
        editor_module.moved(
            draft.base_document,
            published_document(state, draft.replaces or name),
            networks=state.choices.group_names,
        )
        if draft is not None and object_moved(state, draft) and draft.base_document is not None
        else ()
    )
    held = blocked.object_card(status_rows, cluster=cluster, name=name) if name else None
    unresolved = (
        unresolved_servers(str(fields.get("name", "") or name), result.document)
        if result.document and not dns_form
        else []
    )
    own = (
        own_listener_servers(
            state.choices,
            str(fields.get("name", "") or name),
            result.document,
            (backend, *pool_health.values()),
        )
        if result.document and not dns_form
        else []
    )
    mismatched = (
        check_tls_mismatches(str(fields.get("name", "") or name), result.document)
        if result.document and not dns_form
        else []
    )
    shadowed = (
        shadowed_rules(str(fields.get("name", "") or name), result.document)
        if result.document and not dns_form
        else {}
    )
    covered = (
        covered_exceptions(str(fields.get("name", "") or name), result.document)
        if result.document and not dns_form
        else []
    )
    unread = (
        unread_exceptions(str(fields.get("name", "") or name), result.document)
        if result.document and not dns_form
        else []
    )
    patches: dict[str, db.VpatchRule] = {}
    if fields.get("waf_patch_exceptions"):
        with request.app.state.pool.connection() as connection:
            patches = {entry.name: entry for entry in db.vpatch_rules(connection)}
    bench = view_choice.drawn(request) == view_choice.PANEL
    context: dict[str, Any] = {}
    if bench:
        # The panel reads the editor state too.
        from haprion_ui.pages.panel import panel_context
        from haprion_ui.pages.proxies import review_row

        asked = panel.Asked(time=panel.NEXT, proxy=(cluster, name) if name else None)
        if name:
            try:
                context = panel_context(request, config, session, asked)
            except Exception:
                # A missing reading must never take a submitted form with it.
                logging.getLogger(__name__).exception("Could not draw the proxy cable")
            try:
                context["review"] = review_row(request, config, session, cluster, name)
            except Exception:
                logging.getLogger(__name__).exception("Could not read the protection review")
        group = open_group or request.query_params.get("open", "")
        if probe_pool:
            group = "backend" if probe_pool == "0" else f"pool-{probe_pool}-backend"
        problem = result.problem_field if submitted else ""
        context.update(
            panel_address=asked.address,
            part="routes"
            if submitted and result.refused_routes
            else _bench_part(fields, group, focus_field, problem),
            copy_from=copy_from,
        )
    return TEMPLATES.TemplateResponse(
        request,
        "panel-editor.html" if bench else "editor.html",
        {
            **context,
            "blocked_here": held.count if held is not None else 0,
            "username": session.username,
            "role": session.role,
            "csrf_token": auth.csrf_token(token),
            "section": "panel" if bench else "proxies",
            "cluster": cluster,
            #
            # The same colour this cluster carries on every other page. The
            # editor is the one place a person writes rather than reads, and it
            # was the one page that did not say which cluster they are writing
            # to in the way the rest of the interface says it.
            #
            "accent": accent_index(cluster),
            "name": name,
            "existing": stored is not None,
            "form": fields,
            "choices": editor_module.choices(state.choices),
            "complete": state.choices.complete,
            "available": state.available,
            "suggested_cookie": preview_module.suggested_cookie(
                str(fields.get("name", "")).strip()
            ),
            #
            # Read from the model rather than written into the template. The
            # form has no field for the check interval, so every object it
            # writes carries the default - and a hint that names it has to name
            # the value the engine will actually use.
            #
            #
            # A dns check's are dnsdist's (Fas 19a B5), which the engine writes
            # for one when the document says nothing.
            #
            "check_interval": DEFAULT_DNS_INTERVAL if dns_form else DEFAULT_INTERVAL,
            "rate_window": DEFAULT_ABUSE_WINDOW,
            "check_fast_interval": DEFAULT_FAST_INTERVAL,
            "check_down_interval": DEFAULT_DOWN_INTERVAL,
            "check_rise": DEFAULT_DNS_RISE if dns_form else DEFAULT_RISE,
            "check_fall": DEFAULT_DNS_FALL if dns_form else DEFAULT_FALL,
            #
            # DNS is offered once every node of the cluster runs dnsdist (Fas 19a
            # B5): a release with a listener is refused by a node without it.
            #
            "dns_offered": health.dns_everywhere(status_rows, cluster=cluster),
            #
            # Syslog once every node's keepalived reads the file its virtual
            # servers are written to (Fas 19b B4); until then a node installs
            # the file and forwards nothing.
            #
            "syslog_offered": health.syslog_everywhere(status_rows, cluster=cluster),
            "check_protocols": preview_module.CHECK_PROTOCOLS,
            "unresolved_servers": unresolved,
            "own_listener_servers": own,
            "check_tls_mismatches": mismatched,
            "shadowed_rules": shadowed,
            "shadowed_sentences": [rule_order.sentence(*pair) for pair in shadowed.items()],
            "covered_exceptions": covered,
            "unread_exceptions": unread,
            "result": result,
            "draft": draft,
            "back": way_back(request),
            "moved_under": moved_under,
            "moved_sentence": editor_module.moved_sentence(
                name, draft.stage, draft.base_version, state.base_version
            )
            if draft is not None and moved_under
            else "",
            "current_version": state.base_version,
            "work": work,
            "draft_revision": draft_revision,
            "saved_revision": form.saved_revision,
            #
            # Carried from the page that was opened, not read again here: a
            # submission redrawn with the current object's would quietly accept
            # the change it is there to notice. Only the refusal hands over the
            # new one (CR-01).
            #
            "object_fingerprint": (
                form.object_fingerprint if object_fingerprint is None else object_fingerprint
            ),
            "unexpressible": unexpressible,
            #
            # Drawn again with what is not saved: what leaving would lose is
            # told from the form as it is stored, and not from this page.
            #
            "stored_form": kept.form.fields() if unsaved else None,
            "submitted": submitted,
            "waf_offered": features.is_on(features.WAF_ENGINE),
            "patching_offered": features.is_on(features.VIRTUAL_PATCHING),
            "patching_unavailable": waf.patching_unavailable(cluster, status_rows),
            "waf_unavailable": waf.engine(
                read_source(request, config, OBJECTS_SOURCE)[1], status_rows
            ).unavailable(cluster),
            "backend_health": backend,
            "pool_health": pool_health,
            "pool_probes": pool_probes,
            #
            # Offered under *Log only from*: whoever tunes the WAF is most
            # often the one at this page.
            #
            "own_address": client_address(request),
            "open_group": open_group,
            "focus_field": focus_field,
            "waf_exceptions": waf.form_exceptions(
                cluster,
                name,
                str(fields.get("waf_exceptions", "") or ""),
                stored.document if stored is not None else "",
                crs.installed_catalog() if fields.get("waf_exceptions") else {},
                crs.installed_reads() if fields.get("waf_exceptions") else None,
                carried_patches=str(fields.get("waf_patch_exceptions", "") or ""),
                patches=patches,
            ),
            "probe": report,
            #
            # Offered where there is a log to count: the collector's switch,
            # and an object that has been published.
            #
            "block_trial_offered": config.traffic_logs.enabled and stored is not None,
            "block_trial": (
                block_trial_report(request, state, fields, {name, before_name})
                if trying_block and config.traffic_logs.enabled
                else None
            ),
            #
            # Saved changes have their card, which says it (B330): the notice
            # would be the same thing said twice.
            #
            "notice": ""
            if notice == SAVED_NOTICE and getattr(draft, "stage", None) == "saved"
            else notice,
            "action": action,
            "unchanged": editor_module.unchanged(
                result.document, stored.document if stored else None
            ),
            "management_writes": config.management_writes,
            "demo_fixture": config.demo_fixture,
        },
    )


def lookup_again(
    request: Request, config: Config, cluster: str, name: str, csrf_token: str
) -> Response:
    """The stored object saved with its dns server names looked up again (B252, B261)."""

    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes:
        return PlainTextResponse("Not found", status_code=404)
    if session.role != "admin":
        return forbidden_page(request, config)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not auth.csrf_token_is_valid(token, csrf_token):
        return forbidden_page(request, config)
    state = editor_state(request, config, cluster)
    stored = next((view for view in state.stored if view.name == name), None)
    if stored is None:
        return refusal_page(
            request, config, "This cluster has no proxy of that name.", back="/proxies"
        )
    with request.app.state.pool.connection() as connection:
        draft = settled_draft(connection, cluster, name, state_reading(state))
    if draft is not None:
        #
        # Saving the stored object would throw the draft's work away. Saving
        # the draft looks the names up as well.
        #
        return refusal_page(
            request,
            config,
            f"{name} has unsaved or unpublished changes. Save them in the editor; that looks "
            "the names up too.",
            back=proxy_path(cluster, name, "edit"),
        )
    #
    # The names are looked up here, as every save of a dns object does (B261),
    # and the object saved with the addresses they give now. The publish is
    # Versions', with whatever else is saved, and the version says what moved.
    #
    try:
        document = dnsdist_config.with_addresses(
            stored.name, stored.document, resolve_socket.lookup
        )
        load_written(stored.name, document.encode())
    except (ValueError, ModelError) as refusal:
        return refusal_page(request, config, str(refusal), back=proxy_path(cluster, name))
    with request.app.state.pool.connection() as connection:
        hold_cluster_changes(
            connection, state, cluster=cluster, key=stored.name, target=stored.name, replaces=None
        )
        saved = db.save_change(
            connection,
            cluster=cluster,
            object_id=stored.name,
            base_document=published_document(state, stored.name),
            yaml=document,
            base_version=state.base_version,
            base_hash=state.commit or "",
            updated_by=session.username,
            saved_revision=None,
            draft_revision=None,
        )
        db.record_audit_event(
            connection,
            actor=session.username,
            action="save_change",
            cluster=cluster,
            request_id=uuid4(),
            detail={"object": stored.name, "revision": saved.revision, "lookup": True},
        )
        connection.commit()
    return RedirectResponse("/proxies", status_code=303)


def moved_dns_servers(rows: Iterable[Any], *, cluster: str, pools: Collection[str]) -> list[str]:
    """The status's word that a pool's server name moved since publishing (B252).

    The status names the pool; the page of the object owning it repeats the
    sentence, since publishing the object again is the answer.
    """

    return [
        str(warning.get("message", ""))
        for row in rows
        if getattr(row, "cluster", None) == cluster
        for warning in (getattr(row, "warnings", None) or ())
        if isinstance(warning, Mapping)
        and warning.get("code") == status_collect.DNS_SERVER_MOVED
        and status_collect.moved_pool(str(warning.get("message", ""))) in pools
    ]


def _form_defaults(fields: dict[str, Any]) -> dict[str, Any]:
    """The form model's own view of a field mapping.

    `allow_from` is the only one that needs saying: the model holds a list and
    the mapping carries a tuple, and pydantic will not take the tuple for a
    field it was told is a list.
    """

    values = dict(fields)
    values["allow_from"] = list(values.get("allow_from") or ())
    values["deny_from"] = list(values.get("deny_from") or ())
    values["block_exempt_from"] = list(values.get("block_exempt_from") or ())
    values["maintenance_through_from"] = list(values.get("maintenance_through_from") or ())
    values["waf_log_only_from"] = list(values.get("waf_log_only_from") or ())
    return values


#
# Every address these pages send a browser to is built here, from segments that
# have been checked against the rules that define them: the engine's own object
# name rule, and the cluster id the configuration is read with.
#
# What keeps such a redirect on this site is the leading "/proxies" - a
# reference that begins with a single slash takes its host from the page it was
# served from, and no number of ".." segments can put an authority back. The
# checking is what makes that argument unnecessary rather than merely true: the
# only thing that can reach a `Location` header from here is forty characters of
# lowercase letters, digits, hyphens and underscores. A caller that gets this
# far with anything else has a bug, so it is a 404 and not a page - the readable
# refusal belongs where the name was typed, and is done there.
#
def published_document(state: Any, name: str | None) -> str:
    """The object `name` as the reading has it published; empty where nothing of that name is.

    What a draft keeps as its base (0080): the version it was written against
    moves with every publish of anything, and this moves only with the object.
    """

    stored = next((view for view in state.stored if view.name == name), None) if name else None
    return stored.document if stored is not None else ""


def stored_fingerprint(state: EditorState, work: ObjectWork, name: str) -> tuple[str, str]:
    """The published object a page about `name` shows, and what tells whether it moved since.

    A rename that is not published yet is the old object under a new name: it
    is the old one a publish may change meanwhile, and nothing is stored under
    the new (review 26-12-23, R36).
    """

    held = renamed_from(work, name, (view.name for view in state.stored)) or name
    stored = next((view.document for view in state.stored if view.name == held), None)
    return held, editor_module.fingerprint(stored)


def object_moved(state: Any, row: db.ProxyDraft) -> bool:
    """Whether the object this row changes was published differently after the row was written.

    Unknown - False - on a row from before 0080, which `base_hash` judges.
    """

    if row.base_document is None:
        return False
    now = published_document(state, row.replaces or row.object_id)
    return now.strip() != row.base_document.strip()


def carried_base(state: Any, name: str | None, *rows: db.ProxyDraft | None) -> str | None:
    """The base a write on top of somebody's work keeps: that work's, not the object's now.

    Only a save from the whole form, where the page has shown what moved
    underneath, takes the object as it is published now. A draft saved again,
    an exception or a line of advanced config added to a saved change is
    written over the same base as the work it changes - taking the new one
    would call the work current without anybody having seen what moved. A row
    from before 0080 carries None, as it was.
    """

    for row in rows:
        if row is not None:
            return row.base_document
    return published_document(state, name)


def proxy_path(cluster: str, *segments: str) -> str:
    """The URL of a page under `/proxies`, from segments that may be used as one."""

    if not CLUSTER_ID.fullmatch(cluster):
        raise HTTPException(status_code=404)
    for segment in segments:
        if not proxy_model.NAME.fullmatch(segment):
            raise HTTPException(status_code=404)
    return "/proxies/" + "/".join((cluster, *segments))


def way_back(request: Request) -> panel.Asked | None:
    """The page of the panel this one was opened from, where it was (B641).

    Carried in the address, by the form as well, so that every answer on the
    way has it and nothing of it is part of what is saved.
    """

    address = request.query_params.get("back", "")
    if view_choice.drawn(request) == view_choice.PANEL:
        address = own_page(request, address) or ""
    return panel.back_to(address)


def with_back(address: str, back: panel.Asked | None) -> str:
    if back is None:
        return address
    return address + ("&" if "?" in address else "?") + urlencode({"back": back.address})


def back_at(back: panel.Asked, cluster: str, name: str) -> str:
    """The page the panel was left at, showing `name`: what was new or renamed is found under that.

    In *Next*, also when it was left in *Now*: that is where what was saved is seen.
    """

    if back.proxy:
        return replace(back, time=panel.NEXT, proxy=(cluster, name)).address
    return replace(back, time=panel.NEXT, at=cluster + "/" + name).address


def editor_submit(
    request: Request,
    config: Config,
    cluster: str,
    name: str,
    form: editor_module.ObjectForm,
) -> Response:
    """Check the object, save the draft, or throw the draft away.

    Saving is refused for a document the engine cannot read as an object at
    all. Whether it *fits the cluster* is a different question and does not
    block a draft: a hostname another object claims is answered at publish
    time, and a person who cannot save until every neighbour agrees cannot work
    incrementally.
    """

    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes:
        return PlainTextResponse("Not found", status_code=404)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not auth.csrf_token_is_valid(token, form.csrf_token):
        return forbidden_page(request, config)
    if session.role != "admin":
        return forbidden_page(request, config)

    back = way_back(request)
    listing = back.address if back else "/proxies"

    def page(*segments: str) -> str:
        return with_back(proxy_path(cluster, *segments), back)

    dropped = form.drop_exception.removeprefix("p")
    if is_digits(dropped):
        carried = "waf_exceptions" if dropped == form.drop_exception else "waf_patch_exceptions"
        form = form.model_copy(
            update={
                carried: waf.without_form_exception(getattr(form, carried), int(dropped)),
                "drop_exception": "",
            }
        )
        return editor_page(
            request,
            config,
            cluster,
            name,
            form,
            draft_revision=form.expected_revision,
            open_group="waf",
            #
            # A change to the form, not a question about the object: the page
            # answers nothing, so it shows no verdict and no stored object.
            #
            answered=False,
        )

    if form.action in ("check", TRY_BLOCK):
        return editor_page(
            request,
            config,
            cluster,
            name,
            form,
            draft_revision=form.expected_revision,
            open_group="blocking" if form.action == TRY_BLOCK else "",
        )

    #
    # Asking the nodes to try the check the form describes, right now, against
    # the object as it is written on screen - published or not. The poller is
    # woken as well, because what it reports about a deployed backend is the other
    # half of the same question and it costs one notification.
    #
    if _recheck(form.action):
        with request.app.state.pool.connection() as connection:
            db.wake_poller(connection)
        return editor_page(
            request,
            config,
            cluster,
            name,
            form,
            draft_revision=form.expected_revision,
            probe_pool=_recheck(form.action),
        )

    state = editor_state(request, config, cluster)
    typed = str(form.name or "").strip()
    object_id = name or typed
    if not object_id:
        return refusal_page(
            request, config, "A proxy needs a name before it can be saved.", back=listing
        )
    #
    # Checked where the person typed it, and not only where it is used. The rule
    # is the engine's own, so a name refused here is one the publish would refuse
    # anyway - the difference is a page that says which character was the problem
    # rather than a job that fails an hour later. Everything after this point,
    # the draft's key and every link back to it, may treat the name as a name.
    #
    if not proxy_model.NAME.fullmatch(object_id):
        return refusal_page(
            request,
            config,
            f"{object_id} is not a usable proxy name - {proxy_model.name_refusal(object_id)}; "
            f"use {proxy_model.NAME_RULE}.",
            back=listing,
        )
    #
    # Renaming a *published* object really is a new object and a removal. The
    # name is not a label on the document: the generated file is named after it
    # and `guid` derives every section name in it, so no rename leaves the
    # HAProxy configuration untouched. What can be arranged is that the two
    # halves are one act - the publish below carries the new document and the
    # old name's removal in a single set, so the candidate `haproxy -c`
    # validates is the state afterwards and never the moment in between.
    #
    # This used to be refused, and the refusal sent people down a path that
    # does not work: publishing the new name first is refused for claiming a
    # hostname the old object still holds, and removing the old one first takes
    # the site down until the new one is published.
    #
    # A draft that has never been published needs no removal - nothing outside
    # the draft table carries its name yet - so it is only the key that moves,
    # handled below where the draft is written.
    #
    renaming = bool(name) and bool(typed) and typed != name
    published = any(view.name == name for view in state.stored)
    if renaming and not proxy_model.NAME.fullmatch(typed):
        return refusal_page(
            request,
            config,
            f"{typed} is not a usable proxy name - {proxy_model.name_refusal(typed)}; "
            f"use {proxy_model.NAME_RULE}.",
            back=page(name, "edit"),
        )

    draft_revision = int(form.expected_revision) if is_digits(form.expected_revision) else None
    saved_revision = int(form.saved_revision) if is_digits(form.saved_revision) else None
    #
    # A new object has no draft to be a revision of, so the fields are ignored
    # here rather than trusted. They are hidden inputs, and a browser restores
    # hidden inputs when somebody navigates back into a form - so a revision
    # from the object saved a moment ago survived into the new-object form and
    # turned the next save into an update of a row that had never existed. The
    # answer was "the draft changed since it was read", about a draft nobody
    # had ever made, and the work was refused with nowhere obvious to go.
    #
    if not name:
        draft_revision = saved_revision = None

    if form.action == "discard":
        #
        # The top of the work, which is what the page shows: the draft, or the
        # saved change when there is no draft over it (B257).
        #
        if draft_revision is not None:
            stage, discarded_revision = db.DRAFT, draft_revision
        elif saved_revision is not None:
            stage, discarded_revision = db.SAVED, saved_revision
        else:
            return refusal_page(
                request,
                config,
                "There is nothing to discard.",
                back=page(name, "edit"),
            )
        with request.app.state.pool.connection() as connection:
            db.discard_draft(
                connection,
                cluster=cluster,
                object_id=object_id,
                expected_revision=discarded_revision,
                stage=stage,
            )
            db.record_audit_event(
                connection,
                actor=session.username,
                action="discard_draft",
                cluster=cluster,
                request_id=uuid4(),
                detail={"object": object_id, "stage": stage},
            )
            connection.commit()
        #
        # The object's own page, but only while it still is one. A name that is
        # neither stored, served nor drafted is a 404 by design - and after
        # discarding the only draft of an object that was never published, that
        # is exactly what the name has become. Sending somebody to it made the
        # last step of a perfectly ordinary act answer "Not Found".
        #
        # The listing instead, which is where the object no longer is. The name
        # travels in the query so the page can say which one, and it has passed
        # the engine's name rule above, so it is a name and not a fragment of
        # something else.
        #
        if any(view.name == object_id for view in state.stored) or (
            stage == db.DRAFT and saved_revision is not None
        ):
            return RedirectResponse(
                listing if back else proxy_path(cluster, object_id) + "?discarded=1",
                status_code=303,
            )
        return RedirectResponse(
            back.rack if back else "/proxies?discarded=" + object_id, status_code=303
        )

    #
    # No publish here (B257): saved changes are published together, from
    # Versions. A request asking this page to publish is a stale page or a
    # hand-made one, and nothing is written for it.
    #
    if form.action not in ("draft", "save"):
        return PlainTextResponse("Unknown action", status_code=400)

    if state.commit is None:
        return refusal_page(
            request,
            config,
            "The stored proxies have not been read yet, so there is no base to edit against.",
            back=page(object_id, "edit"),
        )
    if not name and any(view.name == object_id for view in state.stored):
        return refusal_page(
            request,
            config,
            "A proxy of that name already exists in this cluster.",
            back=page("new"),
        )
    #
    # The stored object has to be the one the page showed (CR-01). The draft's
    # revision only guards the draft, and with none the save and the publish
    # were made against whatever the cache held now - so a tab opened before
    # somebody else's publish wrote their change away with its old fields.
    # Answered with the form as submitted, and with the object as it now is, so
    # pressing save again is a decision rather than the same accident.
    #
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, object_id, state_reading(state))
    if not name:
        #
        # Whatever stage it is at: a draft hides the saved change under it, so
        # saving beside one lost the new object's page (review 26-12-23, R38).
        #
        if work.top is not None:
            return refusal_page(
                request,
                config,
                f"{object_id} is already taken in this cluster, as a proxy or as a draft.",
                back=page("new"),
            )
        work = ObjectWork()
    shown = next((view for view in state.stored if view.name == name), None) if name else None
    held, current = stored_fingerprint(state, work, name) if name else ("", "")
    if form.object_fingerprint != current:
        return editor_page(
            request,
            config,
            cluster,
            name,
            form,
            draft_revision=form.expected_revision,
            notice=(
                f"{held or object_id} was changed by a publish after this page was opened, so nothing "
                "was saved. Saving this form now replaces that change; to keep it, open the "
                "proxy again."
            ),
            answered=False,
            object_fingerprint=current,
        )

    #
    # A draft this page did not show (XX07). It was started on top of the saved
    # change after the page was opened, and a Save that moved the saved change
    # under it would leave the draft's owner to write over it later without a
    # word about what changed: the draft remembers no revision it was made on.
    #
    if form.action == "save" and work.draft is not None and draft_revision is None:
        raise db.DraftConflict(
            f"{name} has a draft that was started after this page was opened; "
            "open the proxy again to see it before saving"
        )
    #
    # The published name this work takes the place of. A rename of a published
    # object records it on the row (B257), so the publish that eventually
    # carries the row removes the old name too - worked out at the moment of
    # publishing, as it was, a rename saved first and published later lost it
    # and the publish added the new object beside the old one.
    #
    # A name that has been renamed before keeps the first published name: the
    # names in between were never anywhere but here. Renamed back to that name,
    # it is an edit of the published object and replaces nothing.
    #
    replaces = next(
        (row.replaces for row in (work.draft, work.saved) if row is not None and row.replaces),
        None,
    )
    #
    # Only a name that is still published can be replaced. A row saved again
    # after its own publish carried the old name on, and a publish that
    # removes a name the version does not have is refused every time.
    #
    if replaces is not None and not any(view.name == replaces for view in state.stored):
        replaces = None
    if renaming:
        if work.saved is not None and form.action == "draft":
            #
            # The two rows of one object carry one name. A draft that renamed
            # the object while its saved change kept the old name would make
            # them two objects, and saving the draft later would leave the
            # first in the next publish beside the second.
            #
            return refusal_page(
                request,
                config,
                f"{name} has saved changes, so its name can only change with Save.",
                back=page(name, "edit"),
            )
        with request.app.state.pool.connection() as connection:
            taken = settled_draft(connection, cluster, typed, state_reading(state))
        stored_elsewhere = any(view.name == typed for view in state.stored) and typed != replaces
        if stored_elsewhere or taken is not None:
            return refusal_page(
                request,
                config,
                f"{typed} is already taken in this cluster, as a proxy or as a draft.",
                back=page(name, "edit"),
            )
        if published and replaces is None:
            replaces = name
        object_id = typed
    if replaces == object_id:
        replaces = None

    #
    # A draft must be an object. Whether it fits beside its neighbours is a
    # publish question, and refusing to save until every clash is resolved
    # would stop somebody from working towards resolving them.
    #
    # The document the object had before, read under its own name: a rename in the
    # editor is the same object, so what it already had is read as before (B606).
    #
    before, before_name = earlier_document(state.stored, work, object_id, replaces)
    result = editor_module.check(
        form.fields(), state.choices, stored=before, stored_name=before_name
    )
    if result.about_the_object:
        return editor_page(
            request, config, cluster, name, form, draft_revision=form.expected_revision
        )

    #
    # The engine is offered to an object only where it is installed and its
    # switch is on (B231). The form says so; a hand-made post is refused here,
    # with the form as sent.
    #
    stands = [
        *(row.yaml for row in (work.draft, work.saved) if row is not None and not row.deleted),
        shown.document if shown else None,
    ]
    locked = waf.start_refusal(
        object_id,
        result.document,
        stands,
        waf.offered(
            cluster,
            read_source(request, config, OBJECTS_SOURCE)[1],
            read_source(request, config, STATUS_SOURCE)[1],
            engine_on=features.is_on(features.WAF_ENGINE),
            patching_on=features.is_on(features.VIRTUAL_PATCHING),
        ),
    )
    if locked:
        return editor_page(
            request,
            config,
            cluster,
            name,
            form,
            draft_revision=form.expected_revision,
            notice=f"{locked} Nothing was saved.",
            answered=False,
        )

    key = name or object_id
    with request.app.state.pool.connection() as connection:
        if form.action != "draft":
            #
            # Save: the saved change is written and the draft it was
            # finished from goes, in one transaction (B257). A rename
            # moves the saved row's key.
            #
            saved = save_object_change(
                connection,
                state,
                cluster=cluster,
                object_id=key,
                new_object_id=object_id if object_id != key else None,
                document=result.document,
                updated_by=session.username,
                replaces=replaces,
                saved_revision=saved_revision,
                draft_revision=draft_revision,
            )
        elif object_id != key and draft_revision is not None:
            #
            # One statement, not a write and then a delete: a two-step rename
            # can leave the new row standing when the second step is refused -
            # two drafts where somebody had made one. The key moves or it does
            # not.
            #
            saved = db.rename_draft(
                connection,
                cluster=cluster,
                object_id=key,
                new_object_id=object_id,
                yaml=result.document,
                base_version=state.base_version,
                base_hash=state.commit,
                updated_by=session.username,
                base_document=carried_base(state, replaces or key, work.draft),
                replaces=replaces,
                expected_revision=draft_revision,
            )
        else:
            saved = db.save_draft(
                connection,
                cluster=cluster,
                object_id=object_id,
                yaml=result.document,
                base_version=state.base_version,
                base_hash=state.commit,
                updated_by=session.username,
                base_document=carried_base(state, replaces or key, work.draft, work.saved),
                replaces=replaces,
                expected_revision=draft_revision if object_id == key else None,
            )
        detail: dict[str, Any] = {
            "object": object_id,
            "revision": saved.revision,
            "stage": saved.stage,
        }
        if object_id != key:
            detail["renamed_from"] = key
        db.record_audit_event(
            connection,
            actor=session.username,
            action="save_draft" if form.action == "draft" else "save_change",
            cluster=cluster,
            request_id=uuid4(),
            detail=detail,
        )
        connection.commit()

    #
    # 303 rather than a rendered page, as everywhere else that writes: a
    # refresh of this response must not save a second time under a revision
    # that has since moved.
    #
    # A draft is unfinished work, so it goes back to the editor, under the
    # name it was saved as - a new object lands on the object it just created
    # rather than back on the empty form. A save is finished: back to the list,
    # as *Save and publish* went before B257, where the row says it is waiting.
    #
    #
    # Unless a server's name does not resolve from the manager (finding 72):
    # then back to the editor, which says so, rather than to a list that does
    # not - found before the deploy that a node would stop. So too a check and
    # traffic that disagree about TLS (26-11-03): the list shows the check up.
    #
    # The nodes' readings with it, as the editor reads them: a name that only a
    # node points back at the proxy is said there too.
    #
    def loops() -> list[str]:
        _, status_rows = read_source(request, config, STATUS_SOURCE)
        fields = form.fields()
        readings = (
            object_backend(status_rows, state, shown, fields, key),
            *further_pools(status_rows, state, shown, fields, key).values(),
        )
        return own_listener_servers(state.choices, object_id, result.document, readings)

    if form.action == "draft" or (
        result.document
        and form.fields().get("protocol") != "dns"
        and (
            unresolved_servers(object_id, result.document)
            or loops()
            or check_tls_mismatches(object_id, result.document)
            or shadowed_rules(object_id, result.document)
            or covered_exceptions(object_id, result.document)
            or unread_exceptions(object_id, result.document)
        )
    ):
        return RedirectResponse(
            with_back(
                proxy_path(cluster, object_id, "edit") + "?saved=1",
                back and panel.back_to(back_at(back, cluster, object_id)),
            ),
            status_code=303,
        )
    if back is None and view_choice.drawn(request) == view_choice.PANEL:
        back = panel.Asked(time=panel.NEXT, proxy=(cluster, object_id))
    return RedirectResponse(
        back_at(back, cluster, object_id) if back else "/proxies", status_code=303
    )


def save_object_change(
    connection: Any,
    state: EditorState,
    *,
    cluster: str,
    object_id: str,
    new_object_id: str | None = None,
    document: str,
    updated_by: str,
    replaces: str | None = None,
    saved_revision: int | None,
    draft_revision: int | None,
) -> db.ProxyDraft:
    """Write one object's saved change from a whole document, over the object as published now.

    The form's *Save* and the API's create and replace: the one write that
    takes the object as it is now for the base it was changed from.
    """

    if state.commit is None:
        raise ValueError("the stored proxies have not been read yet")
    # Whoever calls, what is saved is held to what a write may be (15-06).
    load_written(new_object_id or object_id, document.encode())
    if replaces is not None and not any(view.name == replaces for view in state.stored):
        replaces = None
    hold_cluster_changes(
        connection,
        state,
        cluster=cluster,
        key=object_id,
        target=new_object_id or object_id,
        replaces=replaces,
    )
    return db.save_change(
        connection,
        cluster=cluster,
        object_id=object_id,
        new_object_id=new_object_id,
        yaml=document,
        base_version=state.base_version,
        base_hash=state.commit,
        updated_by=updated_by,
        base_document=published_document(state, replaces or object_id),
        replaces=replaces,
        saved_revision=saved_revision,
        draft_revision=draft_revision,
    )


def hold_cluster_changes(
    connection: Any,
    state: EditorState,
    *,
    cluster: str,
    key: str,
    target: str,
    replaces: str | None,
) -> None:
    """Take the cluster's saved-changes lock and refuse a rename the saved rows clash with.

    Before every write of a saved change, whatever the path: the check and the
    write under one lock, so a second save sees the first (XY02, V02); and the
    rows read without clearing any, because clearing commits and this runs
    inside the caller's transaction (XY01). Raises `db.DraftConflict`.
    """

    db.lock_cluster_changes(connection, cluster)
    clash = rename_clash(
        unsettled_drafts(connection, cluster, state_reading(state)),
        key=key,
        target=target,
        replaces=replaces,
    )
    if clash:
        raise db.DraftConflict(clash)


def rename_clash(
    rows: Iterable[db.ProxyDraft], *, key: str, target: str, replaces: str | None
) -> str:
    """Why a saved change cannot be written beside the saved renames, or an empty string (XX05).

    A rename is a new object and the removal of the old name, carried by the
    one row. A second row for the old name - another tab, another person, the
    API - would be published beside it, and the publish would add the old name
    back or lose its removal. Said as a conflict, with the name to open,
    because the other work is somebody's intention and neither is dropped.
    """

    saved = [row for row in rows if row.stage == db.SAVED and not row.deleted]
    for row in saved:
        if row.replaces == key and row.object_id != key:
            return (
                f"{key} is being renamed to {row.object_id} in saved changes; "
                f"open {row.object_id} to change it"
            )
    if replaces is not None:
        for row in saved:
            if row.object_id in (key, target):
                continue
            if row.object_id == replaces:
                return (
                    f"{replaces} has saved changes of its own, so {target} cannot take its "
                    "place; publish or discard those first"
                )
            if row.replaces == replaces:
                return f"{replaces} is already being renamed to {row.object_id} in saved changes"
    return ""


def save_removal(
    connection: Any,
    state: EditorState,
    stored: objects.ObjectView,
    *,
    cluster: str,
    existing: ObjectWork,
    updated_by: str,
) -> db.ProxyDraft:
    """Save the removal of a stored object for the next publish; a draft over it goes with it."""

    if state.commit is None:
        raise ValueError("the stored proxies have not been read yet")
    hold_cluster_changes(
        connection, state, cluster=cluster, key=stored.name, target=stored.name, replaces=None
    )
    return db.save_change(
        connection,
        cluster=cluster,
        object_id=stored.name,
        #
        # The stored document, kept as the draft's text. The publish
        # sends `null` and never this - it is here so the row says what
        # is being removed rather than being empty, and so a removal
        # that is refused leaves the object's own text to look at.
        #
        yaml=stored.document,
        base_version=state.base_version,
        base_hash=state.commit,
        updated_by=updated_by,
        base_document=stored.document,
        deleted=True,
        saved_revision=existing.saved.revision if existing.saved else None,
        draft_revision=existing.draft.revision if existing.draft else None,
    )


def removal_bookkeeping(
    stored: Sequence[objects.ObjectView], published: Mapping[str, str | None]
) -> dict[str, dict[str, list[str]]]:
    """`removed_backends` for a publish that removes objects, or nothing (B250).

    A pool is named by itself, so once an object's document is gone the nodes'
    report of its backends says nothing about whose they were - and between the
    publish and the deploy the listing has to say the nodes still serve it.
    Written down here, from the objects helper's own account, as the interface's
    bookkeeping beside `draft`: checked by `operations.prepare` and never passed
    to the helper.
    """

    views = {view.name: view for view in stored}
    written = {
        name: list(view.runtime_backends)
        for name, document in published.items()
        if document is None
        and (view := views.get(name)) is not None
        and view.runtime_backends is not None
    }
    return {"removed_backends": written} if written else {}


def removal_basis(state: EditorState, work: ObjectWork, name: str) -> dict[str, str]:
    """What the removal page showed: the object, its saved change and its draft, as it carries them."""

    return {
        "object_fingerprint": stored_fingerprint(state, work, name)[1],
        "saved_revision": str(work.saved.revision) if work.saved is not None else "",
        "expected_revision": str(work.draft.revision) if work.draft is not None else "",
    }


def removal_submit(
    request: Request,
    config: Config,
    cluster: str,
    name: str,
    csrf_token: str,
    basis: Mapping[str, str],
) -> Response:
    """Save the removal of one object, for the next publish (B257).

    A removal is a saved change like any other: the object leaves the
    repository with the publish that carries it, and the configuration
    generated from it leaves with it. `deleted` is what the row says: not
    that somebody abandoned an edit, but that they decided the object should
    go.

    `basis` is what the page carried (`removal_basis`): work on the object
    begun or saved by somebody since is not thrown away by a page that never
    showed it (review 26-12-23, R37).
    """

    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes:
        return PlainTextResponse("Not found", status_code=404)
    if session.role != "admin":
        return forbidden_page(request, config)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not token or not auth.csrf_token_is_valid(token, csrf_token):
        return refusal_page(
            request, config, "That form had expired. Open the page again.", back="/proxies"
        )

    back = way_back(request)
    listing = back.address if back else "/proxies"
    state = editor_state(request, config, cluster)
    if state.commit is None:
        return refusal_page(
            request,
            config,
            "The stored proxies have not been read yet, so there is no base to remove from.",
            back=listing,
        )
    stored = next((view for view in state.stored if view.name == name), None)
    if stored is None:
        return refusal_page(
            request, config, "This cluster has no proxy of that name to remove.", back=listing
        )

    with request.app.state.pool.connection() as connection:
        existing = settled_work(connection, cluster, name, state_reading(state))
    if basis != removal_basis(state, existing, name):
        return refusal_page(
            request,
            config,
            f"{name} was changed after this page was opened, so its removal was not saved.",
            back=with_back(proxy_path(cluster, name, "remove"), back),
            status_code=409,
        )
    with request.app.state.pool.connection() as connection:
        #
        # A removal is finished work, so it is a saved change (B257). A
        # draft over the object goes with it, as the removal replaced the
        # draft before there were two: there is nothing left to finish.
        #
        saved = save_removal(
            connection,
            state,
            stored,
            cluster=cluster,
            existing=existing,
            updated_by=session.username,
        )
        db.record_audit_event(
            connection,
            actor=session.username,
            action="save_change",
            cluster=cluster,
            request_id=uuid4(),
            detail={"object": name, "revision": saved.revision, "removed": True},
        )
        connection.commit()
    #
    # Saved, not published (B257): the removal goes out with the next publish,
    # and the listing says so on the object's row until then. Back to the list,
    # as every finished save is.
    #
    return RedirectResponse(back_at(back, cluster, name) if back else listing, status_code=303)


def advanced_submit(
    request: Request,
    config: Config,
    cluster: str,
    name: str,
    *,
    action: str,
    text: str,
    handwritten: bool,
    expected_revision: str,
    csrf_token: str,
    object_fingerprint: str = "",
) -> Response:
    """Check the dialog's text, or save it into the object's draft (Fas 17, B223, B225).

    The draft is the editor's draft: the same row, the same revision check and
    the same refusal of a document that is not an object. What is saved is the
    draft's document - or the stored one when there is no draft - with only the
    text and the pool choice changed.
    """

    session = current_session(request)
    if session is None:
        return RedirectResponse("/login", status_code=303)
    if not config.management_writes or not features.is_on(features.ADVANCED_CONFIG):
        return PlainTextResponse("Not found", status_code=404)
    token = request.cookies.get(auth.SESSION_COOKIE, "")
    if not auth.csrf_token_is_valid(token, csrf_token):
        return forbidden_page(request, config)
    if session.role != "admin":
        return forbidden_page(request, config)
    #
    # Check and save; publishing is Versions' (B257).
    #
    if action not in ("check", "save") or not proxy_model.NAME.fullmatch(name):
        return PlainTextResponse("Unknown action", status_code=400)

    def answer(result: advanced_dialog.Answer, *, saved: str = "") -> Response:
        return TEMPLATES.TemplateResponse(
            request,
            "_advanced-answer.html",
            {"answer": result, "saved": saved},
        )

    if len(text) > advanced_dialog.MAX_TEXT:
        return answer(
            advanced_dialog.Answer(
                problem=f"The text is {len(text):,} characters; it may be at most "
                f"{advanced_dialog.MAX_TEXT:,}. Nothing was saved."
            )
        )

    state = editor_state(request, config, cluster)
    stored = next((view for view in state.stored if view.name == name), None)
    with request.app.state.pool.connection() as connection:
        work = settled_work(connection, cluster, name, state_reading(state))
    #
    # The dialog saves finished work (B257), so it starts from the saved change
    # or the stored object - never from a draft somebody has not finished,
    # which would go out with the next publish half-done.
    #
    if work.draft is not None:
        return answer(
            advanced_dialog.Answer(
                problem=f"{name} has a draft. Save or discard it in the editor first."
            )
        )
    draft = work.saved
    if draft is not None and draft.deleted:
        return answer(advanced_dialog.Answer(problem="The saved changes remove this proxy."))
    base = draft.yaml if draft is not None else (stored.document if stored is not None else "")
    if not base or state.commit is None:
        return answer(advanced_dialog.Answer(problem="The stored proxies have not been read yet."))
    try:
        document = advanced_dialog.apply(name, base, text, handwritten=handwritten)
    except (ValueError, ModelError) as exc:
        return answer(advanced_dialog.Answer(problem=str(exc)))
    result = advanced_dialog.check(name, document)
    if not result.problem:
        result = replace(
            result,
            problem=advanced_dialog.cluster_problem(
                name,
                document,
                state.choices.authority_ids,
                complete=state.choices.complete,
                authorities_read=state.choices.authorities_read,
            ),
        )
    if action == "check":
        return answer(result)
    if result.problem:
        return answer(result)
    #
    # The object the page showed, as the editor checks it (CR-01).
    #
    if object_fingerprint != editor_module.fingerprint(stored.document if stored else None):
        return answer(
            replace(
                result,
                problem=f"{name} was changed by a publish after this page was opened, so "
                "nothing was saved. Reload the page to see it as it is now.",
            )
        )
    #
    # Saving what is already there is nothing.
    #
    if editor_module.unchanged(document, base):
        return answer(replace(result, problem="Nothing changed."))

    revision = int(expected_revision) if is_digits(expected_revision) else None
    with request.app.state.pool.connection() as connection:
        try:
            hold_cluster_changes(
                connection,
                state,
                cluster=cluster,
                key=name,
                target=name,
                replaces=draft.replaces if draft is not None else None,
            )
            saved = db.save_change(
                connection,
                cluster=cluster,
                object_id=name,
                yaml=document,
                base_version=state.base_version,
                base_hash=state.commit,
                updated_by=session.username,
                base_document=carried_base(state, name, draft),
                replaces=draft.replaces if draft is not None else None,
                saved_revision=revision,
                draft_revision=None,
            )
        except db.DraftConflict as conflict:
            connection.rollback()
            return answer(
                replace(
                    result, problem=f"{conflict}. Reload the page to see the draft as it is now."
                )
            )
        db.record_audit_event(
            connection,
            actor=session.username,
            action="save_change",
            cluster=cluster,
            request_id=uuid4(),
            detail={"object": name, "revision": saved.revision, "advanced": True},
        )
        connection.commit()
    return answer(result, saved=proxy_path(cluster, name) + "?saved=1")
