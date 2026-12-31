"""The guide through the first cluster (B315, mock approved 26-10-15).

Held here: which step is shown is read from the installation - no cluster, a
cluster being created, one node or two and nothing deployed, a deploy that ran
from the guide - and each step does what the operation it stands for does: the
first node creates the cluster with its block, the second is *Add node*, both
read and shown before anything is queued.
"""

from __future__ import annotations

import copy
import html
import json
import re
import tempfile
import unittest
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import node_enrollment

from haprion_ui import cluster_state, db, demo, first_cluster
from haprion_ui.cluster_nodes import Creating
from haprion_ui.jobs import InFlight
from tests.test_busy_clusters import BadgeReading, held_job, workerless_job
from tests.test_login import configuration
from tests.test_settings_nodes import NOW, NodesPage, block, creation_job, key, with_third_node


def reading(
    nodes: int = 2,
    *,
    deployed: bool = False,
    owner: str = "edge-a",
    vip_state: str | None = None,
    owners: tuple[str, ...] | None = None,
) -> Any:
    """The demo cluster's reading, with the nodes' answers and the status helper's summary agreeing.

    `vip_state` and `owners` give the summary its own say, for a reading in
    which the two do not agree with a single owner.
    """

    row = next(row for row in demo.status_rows(NOW) if row.cluster == "edge-demo")
    result = copy.deepcopy(dict(row.result))
    result["nodes"] = result["nodes"][:nodes]
    for node in result["nodes"]:
        if not deployed:
            node["status"]["release"] = {"version": None, "hash": None}
        node["status"]["vip"]["owner"] = node["name"] == owner
    held = tuple(node["name"] for node in result["nodes"] if node["name"] == owner)
    summary = dict(result.get("summary") or {})
    summary["vip_owners"] = list(held if owners is None else owners)
    summary["vip_state"] = vip_state or ("single_owner" if held else "no_owner")
    result["summary"] = summary
    return replace(row, result=result)


def holder(found: Any, *, now: datetime = NOW) -> cluster_state.ClusterState:
    return cluster_state.read(found, now=now, stale_after=timedelta(minutes=5))


def guide(**facts: Any) -> first_cluster.Guide | None:
    arguments: dict[str, Any] = {
        "clusters": ("edge-demo",),
        "reading": reading(),
        "creations": (),
        "busy": {},
        "vip": "203.0.113.10",
        "phase": "",
        "deployed_recently": False,
        "version": 1,
    }
    arguments.update(facts)
    return first_cluster.guide(**arguments)


def step(found: first_cluster.Guide | None) -> int | None:
    return None if found is None else found.step


class WhichStep(NodesPage):
    def test_from_the_installation_as_it_is(self) -> None:
        creating = Creating("gamma", InFlight("Creating cluster"), None, None, 41)
        failed = Creating("gamma", None, "Creation failed", "gamma-a did not answer", 41)
        cases: dict[str, tuple[dict[str, Any], int, InFlight | None]] = {
            "no cluster": (dict(clusters=(), reading=None), 1, None),
            "being created": (
                dict(clusters=(), reading=None, creations=(creating,)),
                2,
                InFlight("Creating cluster"),
            ),
            "one node": (dict(reading=reading(1)), 3, None),
            "second skipped": (dict(reading=reading(1), phase="skip"), 4, None),
            "two nodes": (dict(), 4, None),
            "two nodes, the published version not read yet": (
                dict(version=None),
                4,
                InFlight("Reading the nodes"),
            ),
            "second joining": (
                dict(busy={"edge-demo": InFlight("Adding node")}),
                3,
                InFlight("Adding node"),
            ),
            "deploying": (
                dict(busy={"edge-demo": InFlight("Deploying")}, phase="deploying"),
                4,
                InFlight("Deploying"),
            ),
            "deployed, not read yet": (
                dict(phase="deploying", deployed_recently=True),
                4,
                InFlight("Reading the nodes"),
            ),
            "done": (
                dict(reading=reading(deployed=True), phase="deploying", deployed_recently=True),
                5,
                None,
            ),
        }
        for name, (facts, expected, busy) in cases.items():
            with self.subTest(name):
                found = guide(**facts)
                self.assertEqual(step(found), expected)
                assert found is not None  # noqa: S101 - narrowed for the next line
                self.assertEqual(found.busy, busy)
        refused = guide(clusters=(), reading=None, creations=(failed,))
        self.assertEqual(refused.problem if refused else None, "gamma-a did not answer")

    def test_the_dashboard_once_a_cluster_is_deployed_or_there_are_two(self) -> None:
        self.assertIsNone(guide(reading=reading(deployed=True)))
        self.assertIsNone(guide(clusters=("edge-demo", "service-demo")))
        self.assertIsNone(guide(reading=None))

    def test_done_names_where_the_address_landed(self) -> None:
        deployed = reading(deployed=True)
        done = guide(
            reading=deployed, phase="deploying", deployed_recently=True, holder=holder(deployed)
        )
        assert done is not None  # noqa: S101 - narrowed for the next line
        self.assertEqual((done.owner, done.standby), ("edge-a", ("edge-b",)))


class DoneSaysServingOnlyWhenItIs(unittest.TestCase):
    """Review 26-12-01, O1: *Done* said a green *Serving* when no node carried
    the address, when two did, and over a node not read. The guide stays
    plain - no fault is drawn on a first look - but *Serving* is said only
    when one node is confirmed, by a reading made after the deploy."""

    def done(self, found: Any, **facts: Any) -> first_cluster.Guide:
        arguments: dict[str, Any] = dict(
            reading=found, phase="deploying", deployed_recently=True, holder=holder(found)
        )
        arguments.update(facts)
        result = guide(**arguments)
        assert result is not None  # noqa: S101 - narrowed for the lines after
        return result

    def test_one_node_or_two_with_one_owner_serve(self) -> None:
        for nodes, standby in ((1, ()), (2, ("edge-b",))):
            with self.subTest(nodes=nodes):
                done = self.done(reading(nodes, deployed=True))
                self.assertEqual((done.step, done.owner, done.standby), (5, "edge-a", standby))

    def test_no_owner_two_owners_or_a_node_not_read_is_deployed_only(self) -> None:
        unread = reading(deployed=True)
        unread.result["nodes"][1]["status_ok"] = False
        for name, found in (
            ("no owner", reading(deployed=True, owner="")),
            (
                "two owners",
                reading(deployed=True, vip_state="split_brain", owners=("edge-a", "edge-b")),
            ),
            ("not every node read", reading(deployed=True, vip_state="incomplete")),
        ):
            with self.subTest(name):
                done = self.done(found)
                self.assertEqual((done.step, done.owner, done.standby), (5, "", ()))
        self.assertNotIn("edge-b", self.done(unread).standby)

    def test_an_old_reading_is_not_serving(self) -> None:
        found = reading(deployed=True)
        done = self.done(found, holder=holder(found, now=NOW + timedelta(hours=1)))
        self.assertEqual((done.step, done.owner), (5, ""))

    def test_a_reading_from_before_the_deploy_waits_for_the_next(self) -> None:
        done = self.done(reading(deployed=True), read_since_deploy=False)
        self.assertEqual((done.step, done.busy), (4, InFlight("Reading the nodes")))


class TheSteps(NodesPage, BadgeReading):
    def first(self, **fields: Any) -> Any:
        form = {"cluster": "gamma", "display_name": "Gamma", "vip": "198.51.100.30"}
        form.update(fields)
        return form

    def test_a_creation_that_does_not_finish_by_itself_neither_spins_nor_refreshes(self) -> None:
        """Review 26-10-29 (rig): the step spun "Held" and redrew itself every 3 s."""

        self.account = replace(self.account, role="admin")
        client = self.client(replace(configuration(), management_writes=True, clusters=()))
        self.sign_in(client)
        for stuck in (held_job, workerless_job):
            with (
                self.subTest(state=stuck.__name__),
                mock.patch(
                    "haprion_ui.db.recent_jobs", return_value=[stuck(creation_job("pending"))]
                ),
            ):
                page = client.get("/first-cluster").text
            self.assert_not_working(page, cluster=None)
            self.assertNotIn('name="haproxy-live"', page)

    def test_name_and_address_are_checked_as_create_cluster_checks_them(self) -> None:
        client = self.client_for()
        refused = self.post_to(client, "/first-cluster/name", **self.first(vip="not-an-address"))
        self.assertEqual(refused.status_code, 400)
        self.assertIn("The VIP must be an IP address", refused.text)
        taken = self.post_to(client, "/first-cluster/name", **self.first(cluster="edge-demo"))
        self.assertIn("There is already a cluster edge-demo.", taken.text)

        page = self.post_to(client, "/first-cluster/name", **self.first())
        self.assertEqual(page.status_code, 200)
        self.assertIn("Run this on the first node", page.text)
        self.assertIn("sudo apt install haprion-node\nsudo haprion-node-key<", page.text)
        self.assertIn('name="vip" value="198.51.100.30"', page.text)
        self.assertEqual(self.queued, [])

    def test_the_first_node_is_shown_and_then_creates_the_cluster(self) -> None:
        client = self.client_for()
        pasted = block("gamma", "gamma-a")
        shown = self.post_to(client, "/first-cluster/first-node", **self.first(block=pasted))
        self.assertEqual(shown.status_code, 200)
        self.assertIn("gamma-a.example.com", shown.text)
        self.assertIn(node_enrollment.fingerprint(key(1)), shown.text)
        self.assertIn(">Add gamma-a</button>", shown.text)
        self.assertEqual(self.queued, [])

        queued = self.post_to(
            client, "/first-cluster/first-node", **self.first(block=pasted, confirm="gamma-a")
        )
        self.assertEqual((queued.status_code, queued.headers["location"]), (303, "/first-cluster"))
        (job,) = self.queued
        self.assertEqual((job["operation"], job["cluster"]), ("cluster_define", "gamma"))
        self.assertEqual(job["payload"]["vip"], "198.51.100.30")
        self.assertEqual(job["payload"]["blocks"], [pasted])

    def test_the_node_s_address_can_be_given_where_its_name_is_not_found(self) -> None:
        """Review 26-10-24, 12-03: the block's hostname -f was the only address there was."""

        client = self.client_for()
        pasted = block("gamma", "gamma-a")
        shown = self.post_to(
            client, "/first-cluster/first-node", **self.first(block=pasted), host="192.0.2.51"
        )
        self.assertIn('name="host" value="192.0.2.51"', shown.text)
        self.assertIn("192.0.2.51", shown.text.split("host key")[0])
        self.post_to(
            client,
            "/first-cluster/first-node",
            **self.first(block=pasted, confirm="gamma-a"),
            host="192.0.2.51",
        )
        (job,) = self.queued
        self.assertEqual(job["payload"]["hosts"], ["192.0.2.51"])

    def test_after_a_failed_creation_the_next_try_has_the_name_and_address(self) -> None:
        #
        # Review 2026-10-18, U1: the step came back with empty hidden fields, so
        # the next try was refused and Back led to an empty first step. From
        # the failed job to a new job queued from the page as it is rendered.
        #
        failed = replace(
            creation_job("failed", finished=NOW, result={"error": {"message": "did not answer"}}),
            payload={
                "action": "add",
                "display_name": "Gamma",
                "vip": "198.51.100.30",
                "node_path": "gamma",
                "blocks": ["sealed"],
                "hosts": ["gamma-a.example.com"],
            },
        )
        with (
            mock.patch("haprion_ui.db.recent_jobs", return_value=[failed]),
            mock.patch("haprion_ui.db.cluster_statuses", return_value=[]),
        ):
            client = self.client(replace(configuration(), management_writes=True, clusters=()))
            self.sign_in(client)
            page = client.get("/first-cluster").text
            hidden = dict(
                re.findall(r'type="hidden" name="(cluster|display_name|vip)" value="([^"]*)"', page)
            )
            self.assertEqual(
                hidden, {"cluster": "gamma", "display_name": "Gamma", "vip": "198.51.100.30"}
            )
            self.assertIn("did not answer", page)

            back = self.post_to(client, "/first-cluster/first-node", **hidden, action="back")
            self.assertIn('name="vip" value="198.51.100.30"', back.text)

            pasted = block("gamma", "gamma-a")
            queued = self.post_to(
                client, "/first-cluster/first-node", **hidden, block=pasted, confirm="gamma-a"
            )
        self.assertEqual(queued.status_code, 303)
        (job,) = self.queued
        self.assertEqual((job["operation"], job["cluster"]), ("cluster_define", "gamma"))
        self.assertEqual(
            (job["payload"]["display_name"], job["payload"]["vip"]), ("Gamma", "198.51.100.30")
        )

    def test_back_keeps_what_was_typed(self) -> None:
        page = self.post_to(
            self.client_for(), "/first-cluster/first-node", **self.first(action="back")
        )
        self.assertIn('value="Gamma"', page.text)
        self.assertIn(">Continue</button>", page.text)

    def test_a_busy_cluster_draws_the_step_after_the_connection_is_given_back(self) -> None:
        """Review 26-11-01: the busy step read on connections of its own while one was held."""

        with (
            mock.patch("haprion_ui.db.queue_job", side_effect=db.ClusterBusy("edge-demo")),
            mock.patch("haprion_ui.db.job_for_key", return_value=None),
        ):
            busy = self.post_to(
                self.client_for(),
                "/first-cluster/second-node",
                cluster="edge-demo",
                block=block("edge-demo", "edge-c"),
                confirm="edge-c",
            )

        self.assertEqual(busy.status_code, 409, busy.text)
        self.assertEqual(self.pool.nested, [])

    def test_a_node_the_cluster_has_is_shown_as_new_keys_here_too(self) -> None:
        """B592, B599: the guide's second node is Add node, so a known node's block updates its keys."""

        self.rows = with_third_node()

        shown = self.post_to(
            self.client_for(),
            "/first-cluster/second-node",
            cluster="edge-demo",
            block=block("edge-demo", "edge-c", one_time=True),
        )

        self.assertIn(
            "already a node: its keys are updated to the block's, and nothing else changes",
            shown.text,
        )
        self.assertNotIn("replaced", shown.text)
        self.assertIn(">Update keys of edge-c</button>", shown.text)

    def test_a_block_without_a_one_time_key_says_so_here_too(self) -> None:
        """Review 26-12-15, F-3: the guide's preview says what the page under Settings says."""

        self.rows = with_third_node()

        shown = self.post_to(
            self.client_for(),
            "/first-cluster/second-node",
            cluster="edge-demo",
            block=block("edge-demo", "edge-c"),
        )

        self.assertIn(html.escape(node_enrollment.BLOCK_WITHOUT_KEY), shown.text)
        self.assertIn("sudo haprion-node-key --new-keys", shown.text)
        self.assertNotIn("its keys are updated to the block's", shown.text)
        self.assertNotIn("Replace", shown.text)
        self.assertIn(">Update keys of edge-c</button>", shown.text)

    def test_the_second_node_is_add_node(self) -> None:
        client = self.client_for()
        pasted = block("edge-demo", "edge-c")
        shown = self.post_to(
            client, "/first-cluster/second-node", cluster="edge-demo", block=pasted
        )
        self.assertIn(">Add edge-c</button>", shown.text)
        self.assertEqual(self.queued, [])

        queued = self.post_to(
            client,
            "/first-cluster/second-node",
            cluster="edge-demo",
            block=pasted,
            confirm="edge-c",
        )
        self.assertEqual((queued.status_code, queued.headers["location"]), (303, "/first-cluster"))
        (job,) = self.queued
        self.assertEqual((job["operation"], job["payload"]["action"]), ("cluster_node", "add"))
        self.assertIs(job["payload"]["deploy"], True)

    def test_the_steps_are_an_admin_s(self) -> None:
        reader = self.client_for(role="reader")
        self.assertEqual(
            self.post_to(reader, "/first-cluster/name", **self.first()).status_code, 403
        )

    def test_waiting_for_the_version_does_not_hide_what_went_wrong(self) -> None:
        found = guide(version=None, failure="Publish failed")

        self.assertEqual(found.problem if found else None, "Publish failed")

    def test_the_node_package_downloads_under_its_versioned_name(self) -> None:
        with tempfile.TemporaryDirectory() as raw:
            release = Path(raw)
            (release / "haprion-node.deb").write_bytes(b"!<arch>\n")
            (release / "INSTALLATION.json").write_text(
                json.dumps({"node_package": {"version": "0.8.0+git1.abc"}})
            )
            with (
                mock.patch.object(first_cluster, "RELEASE", release),
                mock.patch.object(first_cluster, "NODE_PACKAGE", release / "haprion-node.deb"),
            ):
                client = self.client_for()
                answer = client.get("/first-cluster/haprion-node_0.8.0+git1.abc_all.deb")
                missing = client.get("/first-cluster/haprion-node_9_all.deb")
        self.assertEqual(answer.status_code, 200)
        self.assertEqual(answer.content, b"!<arch>\n")
        self.assertEqual(missing.status_code, 404)


class DonePage(NodesPage):
    """The *Done* page as drawn, for a reading made a moment ago after a deploy that finished (O1)."""

    def page(self, found: Any) -> str:
        observed = datetime.now(UTC)
        self.rows = [replace(found, observed_at=observed)]
        deploy = replace(
            creation_job("done", finished=observed - timedelta(minutes=1)),
            operation="deploy",
            cluster="edge-demo",
            payload={},
        )
        with (
            mock.patch("haprion_ui.db.cluster_networks", return_value=[]),
            mock.patch("haprion_ui.db.recent_jobs", return_value=[deploy]),
        ):
            client = self.client(
                replace(configuration(), management_writes=True, clusters=("edge-demo",))
            )
            self.sign_in(client)
            return str(client.get("/first-cluster?first-cluster=deploying").text)

    def test_one_owner_is_serving(self) -> None:
        page = self.page(reading(deployed=True))
        self.assertIn('status-badge-healthy">Serving</span>', page)
        self.assertIn("on edge-a · edge-b standing by", page)

    def test_no_owner_is_deployed_and_nothing_alarming(self) -> None:
        page = self.page(reading(deployed=True, owner=""))
        self.assertNotIn("Serving", page)
        self.assertIn('status-badge-info">Deployed</span>', page)
        self.assertNotIn("status-badge-critical", page)
        self.assertIn('href="/">Go to dashboard</a>', page)


class TheAddress(NodesPage):
    def test_the_deploy_step_names_the_vip_by_its_address(self) -> None:
        """R2 26-10-22, F1: the step showed the node that holds the VIP as the VIP."""

        self.rows = [reading(2, owner="edge-a")]
        with mock.patch("haprion_ui.db.cluster_networks", return_value=demo.network_rows(NOW)):
            client = self.client(
                replace(configuration(), management_writes=True, clusters=("edge-demo",))
            )
            self.sign_in(client)
            page = client.get("/first-cluster").text
        self.assertIn("<strong>192.0.2.20</strong> lands on one of them", page)
        self.assertNotIn("<strong>edge-a</strong> lands on", page)
        self.assertRegex(page, r'name="expected_version" value="[1-9][0-9]*"')

    def test_without_a_network_reading_it_is_the_vip(self) -> None:
        self.rows = [reading(2)]
        with mock.patch("haprion_ui.db.cluster_networks", return_value=[]):
            client = self.client(
                replace(configuration(), management_writes=True, clusters=("edge-demo",))
            )
            self.sign_in(client)
            page = client.get("/first-cluster").text
        self.assertIn("<strong>the VIP</strong> lands on one of them", page)


class OnTheDashboard(NodesPage):
    def test_the_dashboard_stays_the_dashboard_and_its_list_leads_to_the_guide(self) -> None:
        """B328: the guide in the dashboard's place left no way out after an error."""

        with mock.patch("haprion_ui.db.cluster_statuses", return_value=[]):
            client = self.client(replace(configuration(), management_writes=True, clusters=()))
            self.sign_in(client)
            page = client.get("/").text
            guide = client.get("/first-cluster").text
        self.assertIn("Getting started</h3>", page)
        self.assertIn('<a class="secondary-button" href="/first-cluster">Set up</a>', page)
        self.assertNotIn('action="/first-cluster/name"', page)
        self.assertIn("Set up your first cluster", guide)
        self.assertIn('action="/first-cluster/name"', guide)
