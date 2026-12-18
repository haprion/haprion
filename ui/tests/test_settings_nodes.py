"""Settings -> Nodes: which nodes a cluster has, and adding or removing one (B211).

Held here: the page is an admin's behind writes, for a listed cluster; a pasted
block is read and shown - its host key fingerprint and the host - before
anything is queued; only the node's name typed back queues the job, and the
job carries the block and the host and nothing the page invented; a block made
for another cluster, a third-to-last node, the VIP holder and a wrong name are
refused on the page and never reach the worker.
"""

from __future__ import annotations

import ast
import base64
import copy
import html
import re
import tempfile
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest import mock
from uuid import uuid4

from haprion import node_enrollment
from haprion.node_enrollment import Enrollment

from haprion_ui import auth, cluster_nodes, db, demo, first_cluster, jobs
from haprion_ui.db import ManagerCertificates
from tests.test_busy_clusters import BadgeReading, held_job, workerless_job
from tests.test_login import configuration
from tests.test_queue_route import KEY, QueueRouteTestCase, queued

NOW = datetime(2026, 9, 30, 9, 0, tzinfo=UTC)


def key(seed: int) -> str:
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + bytes([seed]) * 32
    return f"ssh-ed25519 {base64.b64encode(blob).decode()}"


ONE_TIME_KEY = (
    "-----BEGIN "
    + "OPENSSH PRIVATE KEY-----\n"
    + "A" * 120
    + "\n-----END "
    + "OPENSSH PRIVATE KEY-----\n"
)


def block(cluster: str = "edge-demo", name: str = "edge-c", *, one_time: bool = False) -> str:
    """A block as `04-node-prepare` prints it (v1), or with a one-time key as `haprion-node-key` does (v2)."""

    return node_enrollment.render(
        Enrollment(
            cluster=None if one_time else cluster,
            name=name,
            host=f"{name}.example.com",
            host_key=key(1),
            config_pull_key=key(2),
            cert_pull_key=key(3),
            join_key=ONE_TIME_KEY if one_time else None,
        )
    )


def with_third_node() -> list[Any]:
    rows = list(demo.status_rows(NOW))
    edge = rows[0]
    result = copy.deepcopy(edge.result)
    third = copy.deepcopy(result["nodes"][1])
    third["name"], third["mgmt_host"] = "edge-c", "edge-c.example.com"
    result["nodes"].append(third)
    rows[0] = replace(edge, result=result)
    return rows


def with_eight_nodes() -> list[Any]:
    rows = list(demo.status_rows(NOW))
    edge = rows[0]
    result = copy.deepcopy(edge.result)
    base = result["nodes"][1]
    result["nodes"] = result["nodes"][:2]
    for index in range(2, 8):
        extra = copy.deepcopy(base)
        extra["name"], extra["mgmt_host"] = f"edge-{index}", f"edge-{index}.example.com"
        result["nodes"].append(extra)
    rows[0] = replace(edge, result=result)
    return rows


def readers_of_known_node(text: str, *, python: bool) -> list[int]:
    """The lines that read an attribute called `known_node`, on any object: the Addition's own."""

    if not python:
        return [
            number
            for number, line in enumerate(text.splitlines(), 1)
            if re.search(r"\.known_node\b", line)
        ]
    found = []
    for node in ast.walk(ast.parse(text)):
        if (
            isinstance(node, ast.Attribute)
            and node.attr == "known_node"
            or (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Name)
                and node.func.id == "getattr"
                and len(node.args) >= 2
                and isinstance(node.args[1], ast.Constant)
                and node.args[1].value == "known_node"
            )
        ):
            found.append(node.lineno)
    return sorted(found)


class NodesPage(QueueRouteTestCase):
    rows: list[Any] | None = None

    def setUp(self) -> None:
        super().setUp()
        patch = mock.patch(
            "haprion_ui.db.cluster_statuses",
            side_effect=lambda _connection: self.rows or list(demo.status_rows(NOW)),
        )
        patch.start()
        self.addCleanup(patch.stop)

    def client_for(self, *, role: str = "admin", writes: bool = True) -> Any:
        self.account = replace(self.account, role=role)
        client = self.client(
            replace(
                configuration(), management_writes=writes, clusters=("edge-demo", "service-demo")
            )
        )
        self.sign_in(client)
        return client

    def post_to(self, client: Any, path: str, **fields: Any) -> Any:
        token = client.cookies[auth.SESSION_COOKIE]
        data = {auth.CSRF_FIELD: auth.csrf_token(token), "idempotency_key": KEY, **fields}
        return client.post(path, data=data, follow_redirects=False)


class ThePage(NodesPage):
    def test_the_page_is_an_admins_behind_writes_for_a_listed_cluster(self) -> None:
        page = self.client_for().get("/settings/nodes/edge-demo")
        self.assertEqual(page.status_code, 200)
        self.assertIn("edge-a", page.text)
        # Which cluster the page is for, in words (Fas 18, finding 58).
        self.assertIn("<h1>Cluster edge-demo — Nodes</h1>", page.text)
        self.assertEqual(self.client_for().get("/settings/nodes/elsewhere").status_code, 404)
        self.assertEqual(
            self.client_for(role="reader").get("/settings/nodes/edge-demo").status_code, 403
        )
        self.assertEqual(
            self.client_for(writes=False).get("/settings/nodes/edge-demo").status_code, 404
        )

    def test_a_node_whose_command_failed_is_not_a_standby(self) -> None:
        """Review 26-10-30, R2: reachable also covers a failed command; Standby needs a status."""

        def failed(row: Any, joining: bool) -> Any:
            if row.cluster != "edge-demo":
                return row
            result = copy.deepcopy(dict(row.result))
            node = result["nodes"][1]
            node.update(reachable=True, status_ok=False, status=None, joining=joining)
            return replace(row, result=result)

        def vip_cell(page: str) -> str:
            return (
                page.split("<strong>edge-b</strong>")[1]
                .split('data-label="VIP">')[1]
                .split("</td>")[0]
            )

        self.rows = [failed(row, False) for row in demo.status_rows(NOW)]
        self.assertEqual(
            vip_cell(self.client_for().get("/settings/nodes/edge-demo").text), "Not reporting"
        )
        self.rows = [failed(row, True) for row in demo.status_rows(NOW)]
        self.assertEqual(
            vip_cell(self.client_for().get("/settings/nodes/edge-demo").text), "Joining"
        )

    def test_before_the_first_deploy_the_page_says_where_to_go(self) -> None:
        """Finding 69: after Joined it was not plain what comes next."""

        def undeployed(row: Any) -> Any:
            if row.cluster != "edge-demo":
                return row
            result = copy.deepcopy(dict(row.result))
            for node in result["nodes"]:
                node["status"]["release"] = {"version": None, "hash": None}
            return replace(row, result=result)

        self.rows = [undeployed(row) for row in demo.status_rows(NOW)]
        page = self.client_for().get("/settings/nodes/edge-demo").text
        self.assertIn("Nothing is deployed yet", page)
        self.assertIn('<a href="/">Dashboard</a>, where Getting started continues.', page)
        self.getting_started_hidden_at = NOW
        page = self.client_for().get("/settings/nodes/edge-demo").text
        self.assertIn('<a href="/">Dashboard</a>.</p>', page)
        self.assertNotIn(
            "Nothing is deployed yet", self.client_for().get("/settings/nodes/service-demo").text
        )

    def test_the_settings_card_lists_each_cluster_s_nodes(self) -> None:
        card = self.client_for().get("/settings").text.split('id="nodes"')[1].split("</section>")[0]
        self.assertIn("edge-a, edge-b", card)
        self.assertIn('href="/settings/nodes/service-demo"', card)

    def test_without_a_cluster_the_card_is_where_the_first_is_created(self) -> None:
        """The card was hidden with no cluster, and Create cluster with it (26-10-14)."""

        served = {
            "server_name": "mgr.example.com",
            "fingerprint_sha256": "d" * 64,
            "common_name": "mgr.example.com",
            "sans": ["mgr.example.com"],
            "issuer": "CN=mgr.example.com",
            "not_after": "2028-09-25T00:00:00Z",
            "self_signed": True,
        }
        manager = ManagerCertificates(
            observed_at=NOW,
            outcome="done",
            result={"interface_served": served},
            warnings=[],
            error=None,
            poll_error=None,
        )
        with (
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[]),
            mock.patch("haprion_ui.db.manager_certificates", return_value=manager),
        ):
            client = self.client(replace(configuration(), management_writes=True, clusters=()))
            self.sign_in(client)
            page = client.get("/settings").text
        #
        # B304: what the interface is served with is the manager's, read with
        # no cluster; it said "could not be read" on a new installation.
        #
        self.assertIn("Made at installation", page)
        self.assertNotIn("could not be read", page)
        self.assertIn('id="nodes"', page)
        card = page.split('id="nodes"')[1].split("</section>")[0]
        self.assertIn('href="/settings/new-cluster"', card)
        self.assertNotIn("<table", card)


class AJobOnThePage(NodesPage, BadgeReading):
    """The badge said "Changing nodes" and stayed after the job was done (Fas 18, 26-10-15)."""

    def test_a_running_addition_is_named_and_the_page_waits_for_it(self) -> None:
        running = db.Job(
            id=7,
            request_id=uuid4(),
            operation="cluster_node",
            cluster="edge-demo",
            payload={"action": "add", "block": "b", "host": "edge-c.example.com"},
            state="running",
            created_at=NOW,
            started_at=NOW,
            finished_at=None,
            exit_code=None,
            outcome=None,
            result=None,
            stderr_excerpt=None,
            idempotency_key=None,
            attempts=1,
        )
        with mock.patch("haprion_ui.db.recent_jobs", return_value=[running]):
            page = self.client_for().get("/settings/nodes/edge-demo")
        self.assertIn("Adding node", page.text)
        self.assertNotIn("Changing nodes", page.text)
        self.assertIn('data-busy="edge-demo"', page.text)
        self.assertIn("/static/waiting.js", page.text)

    def test_a_job_that_does_not_finish_by_itself_does_not_spin(self) -> None:
        """Review 26-10-29 (rig): Held and No worker spun as the operation does."""

        for stuck in (held_job, workerless_job):
            with self.subTest(state=stuck.__name__):
                row = stuck(queued(operation="cluster_node", cluster="edge-demo"))
                with mock.patch("haprion_ui.db.recent_jobs", return_value=[row]):
                    page = self.client_for().get("/settings/nodes/edge-demo").text
                self.assert_not_working(page, cluster="edge-demo")


class AddingANode(NodesPage):
    def test_a_block_is_shown_before_anything_is_queued(self) -> None:
        response = self.post_to(self.client_for(), "/settings/nodes/edge-demo/add", block=block())

        self.assertEqual(response.status_code, 200)
        self.assertIn(node_enrollment.fingerprint(key(1)), response.text)
        self.assertIn('value="edge-c.example.com"', response.text)
        self.assertIn("Type edge-c to add it", response.text)
        self.assertIn(">Add edge-c</button>", response.text)
        self.assertEqual(self.queued, [])

    def test_the_form_reads_the_block_and_offers_the_node_package(self) -> None:
        """Review 2026-10-22, 7-10: the same words as the guide, and its download."""

        for page in ("/settings/nodes/edge-demo", "/settings/new-cluster"):
            with (
                self.subTest(page),
                tempfile.TemporaryDirectory() as release,
                mock.patch.object(first_cluster, "RELEASE", Path(release)),
            ):
                text = self.client_for().get(page).text
                self.assertIn('href="/first-cluster/haprion-node_all.deb" download', text)
                self.assertRegex(text, r">Read blocks?</button>")
                self.assertNotIn(">Add node</button>", text)

    def test_a_second_click_lands_where_the_first_one_did(self) -> None:
        """Review 26-10-24, 02-06: a join key sealed again met its own first job as busy."""

        fields = {"block": block(), "host": "lb-edge-c.example.com", "confirm": "edge-c"}
        client = self.client_for()
        first = self.post_to(client, "/settings/nodes/edge-demo/add", **fields)
        (earlier,) = self.queued
        with (
            mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy("edge-demo")),
            mock.patch("haprion_ui.db.job_for_key", return_value=queued()) as asked,
        ):
            second = self.post_to(client, "/settings/nodes/edge-demo/add", **fields)

        self.assertEqual(second.status_code, 303)
        self.assertEqual(second.headers["location"], first.headers["location"])
        self.assertEqual(asked.call_args.args[1], earlier["idempotency_key"])
        self.assertEqual(
            asked.call_args.kwargs, {"operation": "cluster_node", "cluster": "edge-demo"}
        )

    def test_a_busy_cluster_draws_the_page_after_the_connection_is_given_back(self) -> None:
        """Review 26-11-01: the busy page read on connections of its own while one was held."""

        with (
            mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy("edge-demo")),
            mock.patch("haprion_ui.db.job_for_key", return_value=None),
        ):
            busy = self.post_to(
                self.client_for(),
                "/settings/nodes/edge-demo/add",
                block=block(),
                host="lb-edge-c.example.com",
                confirm="edge-c",
            )

        self.assertEqual(busy.status_code, 409, busy.text)
        self.assertEqual(self.pool.nested, [])

    def test_the_name_typed_back_queues_the_block_and_the_host(self) -> None:
        response = self.post_to(
            self.client_for(),
            "/settings/nodes/edge-demo/add",
            block=block(),
            host="lb-edge-c.example.com",
            confirm="edge-c",
        )

        self.assertEqual(response.status_code, 303, response.text)
        (queued,) = self.queued
        self.assertEqual((queued["operation"], queued["cluster"]), ("cluster_node", "edge-demo"))
        self.assertEqual(
            queued["payload"],
            # B321: deployed in the same job when it is all a deploy would roll out.
            {
                "action": "add",
                "block": block(),
                "host": "lb-edge-c.example.com",
                "deploy": True,
                "requested_by": "operator",
            },
        )

    def test_a_wrong_name_queues_nothing(self) -> None:
        response = self.post_to(
            self.client_for(), "/settings/nodes/edge-demo/add", block=block(), confirm="edge-x"
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.queued, [])

    def test_a_node_the_cluster_has_is_shown_as_new_keys_and_queued_as_an_addition(self) -> None:
        """B592, B599: the same block and name, the preview says the keys are updated."""

        self.rows = with_third_node()
        client = self.client_for()

        preview = self.post_to(client, "/settings/nodes/edge-demo/add", block=block(one_time=True))

        self.assertEqual(preview.status_code, 200)
        self.assertIn("Update the keys of edge-c</h3>", preview.text)
        self.assertIn(node_enrollment.fingerprint(key(1)), preview.text)
        self.assertIn("nothing is published or deployed", preview.text)
        # M-1: a block that repeats the keys held changes none, and the preview cannot tell which.
        self.assertIn("Its keys on the manager are updated to the block's", preview.text)
        self.assertIn("repeats the keys the manager holds changes none.", preview.text)
        # K7-1, B599: one outcome, so no "replaced", and the job page names no such case.
        self.assertNotIn("replaced", preview.text)
        self.assertNotIn("the job says so", preview.text)
        self.assertIn("Type edge-c to update its keys", preview.text)
        self.assertIn(">Update keys of edge-c</button>", preview.text)
        self.assertNotIn("Replace", preview.text)
        self.assertNotIn("Certificates and configuration are then deployed", preview.text)
        self.assertNotIn("no one-time key", preview.text)
        wrong = self.post_to(
            client, "/settings/nodes/edge-demo/add", block=block(one_time=True), confirm="x"
        )
        self.assertIn("Type edge-c to update its keys.", wrong.text)
        self.assertEqual(self.queued, [])

        self.post_to(client, "/settings/nodes/edge-demo/add", block=block(), confirm="edge-c")

        (queued,) = self.queued
        self.assertEqual(queued["payload"]["action"], "add")
        self.assertEqual(queued["payload"]["host"], "edge-c.example.com")
        self.assertIs(queued["payload"]["known_node"], True)

    def test_a_block_without_a_one_time_key_says_so_before_it_is_confirmed(self) -> None:
        """Review 26-12-15, F-3: a block from 04-node-prepare replaces nothing the manager does not hold."""

        self.rows = with_third_node()
        client = self.client_for()

        preview = self.post_to(client, "/settings/nodes/edge-demo/add", block=block())

        self.assertEqual(preview.status_code, 200)
        self.assertIn(html.escape(node_enrollment.BLOCK_WITHOUT_KEY), preview.text)
        self.assertIn("sudo haprion-node-key --new-keys", preview.text)
        self.assertNotIn("Keys the block does not carry then stop working", preview.text)
        self.assertNotIn("Its keys on the manager are updated", preview.text)
        # N-3, B598: heading, confirmation and button say "update" for a node the cluster has.
        self.assertNotIn("Replace", preview.text)
        self.assertNotIn("replace its keys", preview.text)
        self.assertIn("Update the keys of edge-c</h3>", preview.text)
        self.assertIn("Type edge-c to update its keys", preview.text)
        self.assertIn(">Update keys of edge-c</button>", preview.text)
        wrong = self.post_to(client, "/settings/nodes/edge-demo/add", block=block(), confirm="x")
        self.assertEqual(wrong.status_code, 400)
        self.assertNotIn("replace its keys", wrong.text)
        self.assertIn("Type edge-c to update its keys.", wrong.text)
        new = self.post_to(client, "/settings/nodes/edge-demo/add", block=block(name="edge-d"))
        self.assertNotIn("no one-time key", new.text)

    def test_one_sentence_asks_for_the_name_wherever_it_is_asked(self) -> None:
        """N-5, B598: heading, button and sentence say "add" or "update" once, from the Addition."""

        for known_node, note, heading, button, sentence in (
            (False, None, "Add edge-c", "Add edge-c", "Type edge-c to add it."),
            (False, "n", "Add edge-c", "Add edge-c", "Type edge-c to add it."),
            (
                True,
                "n",
                "Update the keys of edge-c",
                "Update keys of edge-c",
                "Type edge-c to update its keys.",
            ),
            (
                True,
                None,
                "Update the keys of edge-c",
                "Update keys of edge-c",
                "Type edge-c to update its keys.",
            ),
        ):
            with self.subTest(known_node=known_node, note=note):
                addition = cluster_nodes.Addition(
                    block="b",
                    name="edge-c",
                    host="edge-c.example.com",
                    suggested_host="edge-c.example.com",
                    fingerprint="f",
                    certificates=True,
                    known_node=known_node,
                    note=note,
                )
                self.assertEqual(
                    (addition.heading, addition.button, addition.confirm_sentence),
                    (heading, button, sentence),
                )
                self.assertEqual(addition.job_payload("b").get("known_node", False), known_node)
        # No other source writes the sentence, and none reads the bare `known_node` of an Addition.
        source = Path(cluster_nodes.__file__).parent
        for path in sorted(source.rglob("*.py")) + sorted(source.rglob("*.html")):
            if path.name == "cluster_nodes.py":
                continue
            with self.subTest(path=path.name):
                text = path.read_text(encoding="utf-8")
                self.assertNotIn("replace its keys", text)
                # The words come from the Addition's properties, never from a copy in a template.
                self.assertNotRegex(text, r"Replace (the )?keys")
                self.assertEqual(readers_of_known_node(text, python=path.suffix == ".py"), [])

    def test_a_reader_of_replaces_is_found_whatever_its_variable_is_called(self) -> None:
        """Review 26-12-18, L-2: the attribute is searched for, not the names the readers use today."""

        for name in ("addition", "preview", "a", "self.pending", "node.addition"):
            with self.subTest(name=name):
                self.assertEqual(
                    readers_of_known_node(f"x = {name}.known_node\n", python=True), [1]
                )
                self.assertEqual(
                    readers_of_known_node(
                        f"{{% if {name}.known_node %}}x{{% endif %}}", python=False
                    ),
                    [1],
                )
        self.assertEqual(readers_of_known_node("x = getattr(a, 'known_node')\n", python=True), [1])
        self.assertEqual(
            readers_of_known_node("x = a.known_node_x\ny = s.replace('a')\n", python=True), []
        )
        self.assertEqual(
            readers_of_known_node("{% if a.updates_keys %}x{% endif %}", python=False), []
        )

    def test_the_refusal_and_the_preview_say_the_same_about_a_block_without_a_key(self) -> None:
        enrollment = node_enrollment.parse(block())
        addition = cluster_nodes.read_addition(
            block(),
            cluster="edge-demo",
            host="",
            count=3,
            rows=[
                cluster_nodes.NodeRow("edge-c", "edge-c.example.com", owner=False, reachable=True)
            ],
        )

        refusal = node_enrollment.block_refused("edge-c", enrollment)

        for text in (refusal, addition.note or ""):
            self.assertIn(node_enrollment.BLOCK_WITHOUT_KEY, text)
            self.assertIn(node_enrollment.NEW_KEYS_ADVICE, text)
        self.assertNotIn("has expired", refusal)

    def test_a_name_known_at_another_host_is_not_shown_as_new_keys(self) -> None:
        self.rows = with_third_node()

        preview = self.post_to(
            self.client_for(),
            "/settings/nodes/edge-demo/add",
            block=block(),
            host="other.example.com",
        )

        self.assertIn(">Add edge-c</button>", preview.text)
        self.assertNotIn("Replace the keys", preview.text)

    def test_a_full_cluster_takes_new_keys_for_its_nodes_and_no_ninth(self) -> None:
        self.rows = with_eight_nodes()
        client = self.client_for()

        self.assertIn('placeholder="haprion-node-v2:', client.get("/settings/nodes/edge-demo").text)
        known = self.post_to(client, "/settings/nodes/edge-demo/add", block=block(name="edge-3"))
        ninth = self.post_to(client, "/settings/nodes/edge-demo/add", block=block(name="edge-9"))

        self.assertEqual(known.status_code, 200)
        self.assertIn("Update the keys of edge-3</h3>", known.text)
        self.assertEqual(ninth.status_code, 400)
        self.assertIn("at most 8 nodes", ninth.text)

    def test_a_block_for_another_cluster_is_refused_on_the_page(self) -> None:
        response = self.post_to(
            self.client_for(), "/settings/nodes/edge-demo/add", block=block("service-demo")
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("made for service-demo", response.text)
        self.assertEqual(self.queued, [])

    def test_something_that_is_not_a_block_is_named(self) -> None:
        response = self.post_to(self.client_for(), "/settings/nodes/edge-demo/add", block="hello")
        self.assertEqual(response.status_code, 400)
        self.assertIn("not an enrollment block", response.text)


class RemovingANode(NodesPage):
    def test_one_of_a_pair_may_go_and_is_asked_for(self) -> None:
        """B302: a cluster of one serves; only its last node stays."""

        response = self.post_to(
            self.client_for(), "/settings/nodes/edge-demo/remove", node="edge-b"
        )
        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("Type edge-b to remove it", response.text)
        self.assertEqual(self.queued, [])

    def test_a_pair_offers_remove_on_the_node_without_the_vip(self) -> None:
        # The page counted "more than two" from before B302 and offered nothing
        # on a pair the removal would have accepted (Fas 18, 26-10-15).
        rows = cluster_nodes.node_rows(
            next(row for row in demo.status_rows(NOW) if row.cluster == "edge-demo")
        )
        self.assertEqual(len(rows), 2)
        owner = next(row.name for row in rows if row.owner)
        other = next(row.name for row in rows if not row.owner)
        page = self.client_for().get("/settings/nodes/edge-demo").text
        forms = re.findall(
            r'action="/settings/nodes/edge-demo/remove".*?name="node" value="([^"]+)"', page
        )
        self.assertEqual(forms, [other])
        self.assertNotIn(owner, forms)

    def test_the_last_node_stays(self) -> None:
        self.assertEqual(
            cluster_nodes.removable(
                [cluster_nodes.NodeRow("a", "a.example.com", owner=True, reachable=True)], "a"
            ),
            "A cluster keeps its last node; remove the cluster instead.",
        )

    def test_a_third_node_is_asked_for_and_then_removed(self) -> None:
        self.rows = with_third_node()
        client = self.client_for()

        asked = self.post_to(client, "/settings/nodes/edge-demo/remove", node="edge-c")
        self.assertIn("Type edge-c to remove it", asked.text)
        self.assertEqual(self.queued, [])

        response = self.post_to(
            client, "/settings/nodes/edge-demo/remove", node="edge-c", confirm="edge-c"
        )
        self.assertEqual(response.status_code, 303, response.text)
        (queued,) = self.queued
        self.assertEqual(
            queued["payload"],
            {"action": "remove", "node": "edge-c", "deploy": True, "requested_by": "operator"},
        )

    def test_the_vip_holder_is_not_offered_and_is_refused(self) -> None:
        self.rows = with_third_node()
        response = self.post_to(
            self.client_for(), "/settings/nodes/edge-demo/remove", node="edge-a"
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("holds the VIP", response.text)

    def test_a_host_the_cluster_file_wrote_with_capitals_is_the_known_node(self) -> None:
        """B594, A-4: the block's host is lower case, the row's is as the file has it."""

        rows = [
            cluster_nodes.NodeRow("edge-c", "Edge-C.Example.com", owner=False, reachable=True)
        ] * 8
        addition = cluster_nodes.read_addition(
            block(), cluster="edge-demo", host="", count=8, rows=rows
        )
        self.assertEqual(addition.name, "edge-c")

    def test_a_host_change_is_judged_whatever_the_capitals(self) -> None:
        rows = [
            cluster_nodes.NodeRow("a", "A.Example.com", owner=True, reachable=True),
            cluster_nodes.NodeRow("b", "B.example.com", owner=False, reachable=True),
        ]
        with self.assertRaisesRegex(cluster_nodes.FormProblem, "already reached"):
            cluster_nodes.read_host_change(rows, "a", "a.example.com")
        with self.assertRaisesRegex(cluster_nodes.FormProblem, "another node's host"):
            cluster_nodes.read_host_change(rows, "a", "b.example.com")

    def test_removable_says_why_not(self) -> None:
        rows = [
            cluster_nodes.NodeRow("a", "a.example.com", owner=True, reachable=True),
            cluster_nodes.NodeRow("b", "b.example.com", owner=False, reachable=True),
            cluster_nodes.NodeRow("c", "c.example.com", owner=False, reachable=False),
        ]
        self.assertIsNone(cluster_nodes.removable(rows, "c"))
        self.assertIn("holds the VIP", cluster_nodes.removable(rows, "a") or "")
        self.assertIn("not a node", cluster_nodes.removable(rows, "z") or "")


class ChangingAHost(NodesPage):
    """The same node at another name (B295): asked for, then queued with nothing invented."""

    def test_the_button_asks_for_the_host_with_the_current_one_filled_in(self) -> None:
        client = self.client_for()
        token = client.cookies[auth.SESSION_COOKIE]

        asked = client.post(
            "/settings/nodes/edge-demo/host",
            data={auth.CSRF_FIELD: auth.csrf_token(token), "node": "edge-a"},
            follow_redirects=False,
        )

        self.assertEqual(asked.status_code, 200)
        self.assertIn("Change host — edge-a", asked.text)
        self.assertIn('value="edge-a.demo.example"', asked.text)
        self.assertEqual(self.queued, [])

    def test_a_new_host_queues_the_node_and_the_host(self) -> None:
        response = self.post_to(
            self.client_for(),
            "/settings/nodes/edge-demo/host",
            node="edge-a",
            host="LB-01.example.com",
        )

        self.assertEqual(response.status_code, 303, response.text)
        (queued,) = self.queued
        self.assertEqual((queued["operation"], queued["cluster"]), ("cluster_node", "edge-demo"))
        self.assertEqual(
            queued["payload"],
            {
                "action": "host",
                "node": "edge-a",
                "host": "lb-01.example.com",
                "requested_by": "operator",
            },
        )

    def test_what_the_page_refuses_queues_nothing(self) -> None:
        for host, said in (
            ("edge-a.demo.example", "already reached at"),
            ("edge-b.demo.example", "another node"),
            ("not a host", "not a host name"),
        ):
            with self.subTest(host):
                response = self.post_to(
                    self.client_for(), "/settings/nodes/edge-demo/host", node="edge-a", host=host
                )
                self.assertEqual(response.status_code, 400)
                self.assertIn(said, response.text)
        self.assertEqual(self.queued, [])

    def test_a_node_the_cluster_does_not_have_is_not_found(self) -> None:
        response = self.post_to(
            self.client_for(), "/settings/nodes/edge-demo/host", node="edge-x", host="x.example.com"
        )
        self.assertEqual(response.status_code, 404)

    def test_the_row_offers_it(self) -> None:
        page = self.client_for().get("/settings/nodes/edge-demo")
        self.assertEqual(page.text.count(">Change host</button>"), 2)


class TheListFollowsTheClusterFile(NodesPage):
    """Once the poller has read the cluster file, the pages draw its clusters (B206)."""

    def test_the_poller_s_list_replaces_the_configured_one(self) -> None:
        patch = mock.patch("haprion_ui.db.cluster_list", return_value=("service-demo",))
        patch.start()
        self.addCleanup(patch.stop)
        client = self.client_for()

        card = client.get("/settings").text.split('id="nodes"')[1].split("</section>")[0]
        self.assertIn('href="/settings/nodes/service-demo"', card)
        self.assertNotIn('href="/settings/nodes/edge-demo"', card)
        self.assertEqual(client.get("/settings/nodes/edge-demo").status_code, 404)


class ClusterPage(NodesPage):
    def setUp(self) -> None:
        super().setUp()
        for name, rows in (
            ("cluster_certificates", lambda _connection: list(demo.certificate_rows(NOW))),
            ("manager_certificates", lambda _connection: demo.manager_certificates(NOW)),
        ):
            patch = mock.patch(f"haprion_ui.db.{name}", side_effect=rows)
            patch.start()
            self.addCleanup(patch.stop)

    def creation(self, **fields: Any) -> dict[str, Any]:
        form = {
            "cluster": "gamma",
            "display_name": "Gamma",
            "vip": "198.51.100.30",
            "address_prefix": "24",
            "default_certificate": "demo.example.pem",
            "block_1": block("gamma", "gamma-a"),
            "block_2": block("gamma", "gamma-b").replace("\n", ""),
            "host_2": "lb-gamma-b.example.com",
        }
        form.update(fields)
        return form


class CreatingACluster(ClusterPage):
    """Held here: both blocks are read and shown before anything is queued, and the ID
    typed back queues exactly the request `haprion-cluster add` sends."""

    def test_the_card_offers_it_and_the_page_lists_the_registry(self) -> None:
        client = self.client_for()
        card = client.get("/settings").text.split('id="nodes"')[1].split("</section>")[0]
        self.assertIn('href="/settings/new-cluster"', card)
        page = client.get("/settings/new-cluster")
        self.assertEqual(page.status_code, 200)
        self.assertIn('<option value="internal.demo.example.pem">', page.text)
        self.assertEqual(
            self.client_for(role="reader").get("/settings/new-cluster").status_code, 403
        )

    def test_both_nodes_are_shown_before_anything_is_queued(self) -> None:
        response = self.post_to(self.client_for(), "/settings/new-cluster", **self.creation())

        self.assertEqual(response.status_code, 200, response.text)
        self.assertIn("gamma-a.example.com", response.text)
        self.assertIn("lb-gamma-b.example.com", response.text)
        self.assertIn(node_enrollment.fingerprint(key(1)), response.text)
        self.assertIn("Type gamma to create it", response.text)
        self.assertEqual(self.queued, [])

    def test_the_id_typed_back_queues_the_request(self) -> None:
        response = self.post_to(
            self.client_for(), "/settings/new-cluster", **self.creation(confirm="gamma")
        )

        self.assertEqual(response.status_code, 303, response.text)
        self.assertEqual(response.headers["location"], "/settings/new-cluster?creating=gamma")
        (queued,) = self.queued
        self.assertEqual((queued["operation"], queued["cluster"]), ("cluster_define", "gamma"))
        self.assertEqual(
            queued["payload"],
            {
                "action": "add",
                "display_name": "Gamma",
                "vip": "198.51.100.30",
                "node_path": "gamma",
                "default_certificate": "demo.example.pem",
                "blocks": [block("gamma", "gamma-a"), block("gamma", "gamma-b")],
                "hosts": ["gamma-a.example.com", "lb-gamma-b.example.com"],
                "address_prefix": 24,
                "requested_by": "operator",
            },
        )

    def test_without_a_display_name_the_cluster_is_named_by_its_id(self) -> None:
        """Review 2026-10-22, 7-16: no page shows the name, so it is not asked for."""

        self.post_to(
            self.client_for(),
            "/settings/new-cluster",
            **(self.creation(confirm="gamma") | {"display_name": ""}),
        )

        (queued,) = self.queued
        self.assertEqual(queued["payload"]["display_name"], "gamma")

    def test_one_node_and_no_certificate_queue_the_request_without_them(self) -> None:
        """B302: the first node now, the second from the Nodes card; a certificate later."""

        response = self.post_to(
            self.client_for(),
            "/settings/new-cluster",
            **self.creation(default_certificate="", block_2="", host_2="", confirm="gamma"),
        )

        self.assertEqual(response.status_code, 303, response.text)
        (queued,) = self.queued
        self.assertEqual(
            queued["payload"],
            {
                "action": "add",
                "display_name": "Gamma",
                "vip": "198.51.100.30",
                "node_path": "gamma",
                "blocks": [block("gamma", "gamma-a")],
                "hosts": ["gamma-a.example.com"],
                "address_prefix": 24,
                "requested_by": "operator",
            },
        )

    def test_what_the_engine_refuses_is_said_on_the_page(self) -> None:
        for fields, message in (
            ({"cluster": "edge-demo"}, "already a cluster edge-demo"),
            ({"default_certificate": "elsewhere.pem"}, "from the registry"),
            ({"block_2": block("service-demo", "gamma-b")}, "was made for &#39;service-demo&#39;"),
            ({"block_2": block("gamma", "gamma-a")}, "must be two nodes"),
            ({"vip": "not-an-address"}, "must be an IP address"),
            ({"address_prefix": "40"}, "does not fit the VIP"),
            ({"block_1": "hello"}, "not an enrollment block"),
        ):
            with self.subTest(fields=fields):
                response = self.post_to(
                    self.client_for(), "/settings/new-cluster", **self.creation(**fields)
                )
                self.assertEqual(response.status_code, 400)
                self.assertIn(message, response.text)
        self.assertEqual(self.queued, [])

    def test_a_wrong_id_queues_nothing(self) -> None:
        response = self.post_to(
            self.client_for(), "/settings/new-cluster", **self.creation(confirm="gamm")
        )
        self.assertEqual(response.status_code, 400)
        self.assertEqual(self.queued, [])


class ACertificateJobDoesNotRedrawThePagesThatDoNotShowIt(ClusterPage):
    """Review 26-12-03, U5: a page that says nothing of the job is not redrawn for it."""

    def test_the_nodes_page_and_the_new_cluster_page_stay_still(self) -> None:
        running = jobs.InFlight("Issuing certificate")
        with mock.patch("haprion_ui.jobs.certificate_in_flight", return_value=running):
            client = self.client_for()
            for address in ("/settings/nodes/edge-demo", "/settings/new-cluster"):
                with self.subTest(address=address):
                    page = client.get(address)
                    self.assertEqual(page.status_code, 200)
                    self.assertNotIn("haproxy-live", page.text)
            # The pages that do say it are drawn live, as before.
            self.assertIn("haproxy-live", client.get("/settings").text)


class RemovingACluster(ClusterPage):
    def test_it_is_asked_for_and_then_queued(self) -> None:
        client = self.client_for()
        self.assertIn(
            "/settings/nodes/service-demo/remove-cluster",
            client.get("/settings/nodes/service-demo").text,
        )

        asked = self.post_to(client, "/settings/nodes/service-demo/remove-cluster")
        self.assertIn("Type service-demo to remove it", asked.text)
        self.assertIn("keep serving the VIP", asked.text)
        self.assertEqual(self.queued, [])

        response = self.post_to(
            client, "/settings/nodes/service-demo/remove-cluster", confirm="service-demo"
        )
        self.assertEqual(response.status_code, 303, response.text)
        (queued,) = self.queued
        self.assertEqual(
            (queued["operation"], queued["cluster"], queued["payload"]),
            ("cluster_define", "service-demo", {"action": "remove", "requested_by": "operator"}),
        )

    def test_the_last_cluster_is_offered_too(self) -> None:
        """B302: a manager may have no clusters; it is installed with none."""

        patch = mock.patch("haprion_ui.db.cluster_list", return_value=("service-demo",))
        patch.start()
        self.addCleanup(patch.stop)

        self.assertIn("remove-cluster", self.client_for().get("/settings/nodes/service-demo").text)
        self.assertIsNone(cluster_nodes.cluster_removable(("service-demo",), "service-demo"))


class AClusterWithUnpublishedWork(ClusterPage):
    """Review 26-10-24, 11-02: its drafts outlived it and held certificate deletion back."""

    def test_its_drafts_and_saved_changes_stop_the_removal_and_are_named(self) -> None:
        draft = mock.Mock(object_id="shop")
        with (
            mock.patch("haprion_ui.db.cluster_drafts", return_value=[draft]),
            mock.patch("haprion_ui.db.cluster_changes", return_value={"network": object()}),
        ):
            response = self.post_to(
                self.client_for(),
                "/settings/nodes/service-demo/remove-cluster",
                confirm="service-demo",
            )

        self.assertEqual(response.status_code, 400)
        self.assertIn("unpublished work: shop, the saved network", response.text)
        self.assertEqual(self.queued, [])

    def test_the_rule_names_what_waits(self) -> None:
        self.assertIn(
            "shop",
            cluster_nodes.cluster_removable(("alpha",), "alpha", ["shop"]) or "",
        )


class ARemovedClusterLeavesThePages(NodesPage):
    """Review 2026-09-30 F1: with the list from the cluster file, a removed cluster's cache is not drawn."""

    def test_the_cluster_file_s_list_decides_what_the_dashboard_draws(self) -> None:
        patch = mock.patch("haprion_ui.db.cluster_list", return_value=("service-demo",))
        patch.start()
        self.addCleanup(patch.stop)

        page = self.client_for().get("/").text

        self.assertIn("service-demo", page)
        self.assertNotIn("edge-demo", page)
        self.assertNotIn("Not configured", page)

    def test_with_the_list_from_ui_toml_the_old_card_stays(self) -> None:
        self.account = replace(self.account, role="admin")
        client = self.client(replace(configuration(), clusters=("service-demo",)))
        self.sign_in(client)

        page = client.get("/").text

        self.assertIn("Not configured", page)


def creation_job(state: str, *, finished: datetime | None = None, result: Any = None) -> db.Job:
    return db.Job(
        id=41,
        request_id=uuid4(),
        operation="cluster_define",
        cluster="gamma",
        payload={"action": "add", "display_name": "Gamma"},
        state=state,
        created_at=NOW,
        started_at=NOW,
        finished_at=finished,
        exit_code=None,
        outcome=None,
        result=result,
        stderr_excerpt=None,
        idempotency_key=None,
        attempts=1,
    )


class AClusterBeingCreated(NodesPage, BadgeReading):
    """After Create cluster the admin landed on Jobs to see anything (Fas 18 finding 51).

    Held on the page it was made from, as the guide's first-node step does
    (finding 57): the cluster with a running badge until the poller has read
    it, busy for the page's waiting loop as long; once listed, the cluster's
    own page, saying what was joined; a creation that failed says why there.
    The Settings card has the cluster's row and badge too.
    """

    def page(self, jobs: list[db.Job], path: str) -> Any:
        with mock.patch("haprion_ui.db.recent_jobs", return_value=jobs):
            client = self.client_for()
            page = client.get(path, follow_redirects=False)
            busy = client.get("/clusters/busy").json()["busy"]
        return page, busy

    def card(self, page: Any) -> str:
        return str(page.text.split('id="nodes"')[1].split("</section>")[0])

    def test_a_queued_creation_is_shown_where_it_was_made(self) -> None:
        for state in ("pending", "running"):
            with self.subTest(state=state):
                page, busy = self.page(
                    [creation_job(state)], "/settings/new-cluster?creating=gamma"
                )
                self.assertIn("<h3>gamma</h3>", page.text)
                self.assertIn('data-busy="gamma"', page.text)
                self.assertIn("Creating cluster", page.text)
                self.assertNotIn('name="block_1"', page.text)
                self.assertEqual(busy.get("gamma"), "Creating cluster")
                card = self.card(self.page([creation_job(state)], "/settings")[0])
                self.assertIn('data-busy="gamma"', card)

    def test_a_creation_that_does_not_finish_by_itself_does_not_spin(self) -> None:
        """Review 26-10-29 (rig): Held and No worker spun as Creating cluster does."""

        for stuck in (held_job, workerless_job):
            with self.subTest(state=stuck.__name__):
                row = stuck(creation_job("pending"))
                page, busy = self.page([row], "/settings/new-cluster?creating=gamma")
                self.assert_not_working(page.text, cluster="gamma")
                self.assertIn(busy.get("gamma"), {"Held", "No worker"})
                self.assert_not_working(self.card(self.page([row], "/settings")[0]), "gamma")

    def test_a_finished_creation_waits_for_the_poller_and_then_lets_go(self) -> None:
        just = creation_job("done", finished=datetime.now(UTC))
        page, busy = self.page([just], "/settings")
        self.assertIn('data-busy="gamma"', self.card(page))
        self.assertIn("gamma", busy)

        long_ago = creation_job("done", finished=NOW)
        page, busy = self.page([long_ago], "/settings")
        self.assertNotIn("gamma", self.card(page))
        self.assertNotIn("gamma", busy)

    def test_once_listed_it_goes_to_the_cluster_and_says_what_was_joined(self) -> None:
        page, _ = self.page([], "/settings/new-cluster?creating=edge-demo")
        self.assertEqual(page.status_code, 303)
        self.assertEqual(page.headers["location"], "/settings/nodes/edge-demo?joined=1")
        joined, _ = self.page([], "/settings/nodes/edge-demo?joined=1")
        self.assertIn("Joined edge-a, edge-b", joined.text)
        plain, _ = self.page([], "/settings/nodes/edge-demo")
        self.assertNotIn("Joined", plain.text)
        for odd in ("?creating=gamma", "?creating=../x", "?creating="):
            with self.subTest(query=odd):
                page, _ = self.page([], f"/settings/new-cluster{odd}")
                self.assertEqual(page.status_code, 200)
                self.assertIn('name="block_1"', page.text)

    def test_a_failed_creation_says_why_where_it_was_made(self) -> None:
        failed = creation_job(
            "blocked",
            finished=NOW,
            result={"error": {"code": "node_unreachable", "message": "gamma-a did not answer"}},
        )
        page, busy = self.page([failed], "/settings/new-cluster?creating=gamma")
        self.assertIn("Creating the cluster was refused: gamma", page.text)
        self.assertIn("gamma-a did not answer", page.text)
        self.assertIn('href="/jobs?job=41#job-41"', page.text)
        self.assertIn('name="block_1"', page.text)
        self.assertNotIn('data-busy="gamma"', page.text)
        self.assertNotIn("gamma", busy)
