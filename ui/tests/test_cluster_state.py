"""One reading of a cluster, held against the deploy's own answer for the same reading (pass 53)."""

from __future__ import annotations

import copy
import json
import unittest
from datetime import UTC, datetime, timedelta
from itertools import product
from pathlib import Path

from haprion import cluster_status, deploy_plan, status_collect
from haprion.deploy_plan import Action, VipState

from haprion_ui import cluster_state, dashboard, db
from haprion_ui.cluster_state import Source

FIXTURES = Path(__file__).parents[2] / "fixtures" / "haprion-status" / "valid"
NOW = datetime(2026, 12, 31, 12, 0, tzinfo=UTC)
STALE = timedelta(minutes=1)
SILENT = "silent"


def status(*nodes: tuple[str, int | None, bool | None | str]) -> db.ClusterStatus:
    """A reading as the engine writes it: each node's name, version and VIP answer, or SILENT."""

    envelope = json.loads((FIXTURES / "done-single-owner.json").read_text(encoding="utf-8"))
    like = envelope["result"]["nodes"][0]
    entries = []
    for name, version, owner in nodes:
        entry = {**copy.deepcopy(like), "name": name}
        if owner == SILENT:
            entry.update(reachable=False, status_ok=False, status=None)
        else:
            entry["status"]["vip"]["owner"] = owner
            entry["status"]["release"] = (
                None
                if version is None
                else {**entry["status"]["release"], "version": version, "hash": str(version) * 40}
            )
        entries.append(entry)
    state, owners, _unknown = status_collect._vip_state(entries)
    result = {
        **envelope["result"],
        "nodes": entries,
        "summary": {
            **envelope["result"]["summary"],
            "vip_state": str(state),
            "vip_owners": owners,
        },
    }
    return db.ClusterStatus("alpha", NOW, "done", result, [], None, None)


def last(
    node: str,
    version: int | None,
    *,
    answered: int = 60,
    held: int | None = None,
    held_on: int | None = None,
) -> db.NodeLastStatus:
    """What a node said so many minutes ago, and when it was last confirmed to hold the VIP.

    `held_on` is the version it ran then, where it runs another one now.
    """

    served = None if held is None else version if held_on is None else held_on
    return db.NodeLastStatus(
        cluster="alpha",
        node=node,
        version=version,
        commit=None if version is None else str(version) * 40,
        holds_vip=None,
        answered_at=NOW - timedelta(minutes=answered),
        held_vip_at=None if held is None else NOW - timedelta(minutes=held),
        held_version=served,
        held_commit=None if served is None else str(served) * 40,
    )


def read(
    reading: db.ClusterStatus, *said: db.NodeLastStatus, now: datetime = NOW
) -> cluster_state.ClusterState:
    return cluster_state.read(reading, now=now, stale_after=STALE, last=said)


class WhetherADeployGoes(unittest.TestCase):
    def test_the_answer_is_the_deploy_s_own_for_every_picture_of_two_and_three_nodes(self) -> None:
        """INCOMPLETE goes on and UNKNOWN stops; no page has a rule of its own for it."""

        seen = set()
        for count in (1, 2, 3):
            for answers in product((True, False, None, SILENT), repeat=count):
                with self.subTest(answers=answers):
                    reading = status(*((f"node-{i}", 6, one) for i, one in enumerate(answers)))
                    state = read(reading)
                    seen.add(state.vip_state)
                    observed = cluster_status.parse_status({"result": reading.result}).observation()
                    first = deploy_plan.next_step(observed)
                    forced = deploy_plan.next_step(observed, allow_vip_unknown=True)
                    blocked = first.action is Action.BLOCKED
                    self.assertEqual(state.outlook.blocked, first.reason if blocked else "")
                    self.assertEqual(
                        state.outlook.overridable, blocked and forced.action is not Action.BLOCKED
                    )
                    self.assertEqual(state.outlook.skipped, () if blocked else state.silent)
        self.assertEqual(seen, set(VipState))

    def test_a_silent_node_and_one_that_cannot_say_are_two_things(self) -> None:
        incomplete = read(status(("node-a", 6, False), ("node-b", 6, SILENT)))
        self.assertIs(incomplete.vip_state, VipState.INCOMPLETE)
        self.assertEqual(
            (incomplete.outlook.blocked, incomplete.outlook.skipped), ("", ("node-b",))
        )
        unknown = read(status(("node-a", 6, False), ("node-b", 6, None)))
        self.assertIs(unknown.vip_state, VipState.UNKNOWN)
        self.assertIn("ownership is unknown", unknown.outlook.blocked)
        self.assertTrue(unknown.outlook.overridable)
        self.assertNotEqual(incomplete.vip_words, unknown.vip_words)

    def test_no_node_answering_is_incomplete_and_stops_all_the_same(self) -> None:
        state = read(status(("node-a", 6, SILENT), ("node-b", 6, SILENT)))
        self.assertIs(state.vip_state, VipState.INCOMPLETE)
        self.assertIn("no node returned usable status", state.outlook.blocked)
        self.assertFalse(state.outlook.overridable)

    def test_split_brain_has_no_way_past(self) -> None:
        outlook = read(status(("node-a", 6, True), ("node-b", 6, True))).outlook
        self.assertIn("split brain", outlook.blocked)
        self.assertFalse(outlook.overridable)

    def test_nobody_holding_it_goes_with_a_warning(self) -> None:
        outlook = read(status(("node-a", 6, False), ("node-b", 6, False))).outlook
        self.assertEqual(outlook.blocked, "")
        self.assertIn("it is down", outlook.warnings[0])

    def test_a_reading_the_deploy_cannot_act_on_is_blocked_in_its_words(self) -> None:
        unread = db.ClusterStatus("alpha", NOW, "unavailable", {}, [], None, "no answer")
        state = read(unread, last("node-a", 6, held=60))
        self.assertIsNone(state.vip_state)
        self.assertIn("no nodes", state.outlook.blocked)
        newer = status(("node-a", 6, True))
        newer.result["summary"]["vip_state"] = "something_new"
        self.assertIn("something_new", read(newer).outlook.blocked)


class WhatVisitorsAreServed(unittest.TestCase):
    def served(
        self, reading: db.ClusterStatus, *said: db.NodeLastStatus
    ) -> tuple[str, int | None, Source, bool] | None:
        found = read(reading, *said).served
        if found is None:
            return None
        return found.node, found.version, found.source, found.current

    def test_the_holder_s_version_also_when_another_node_is_silent_or_unsure(self) -> None:
        for other in (False, None, SILENT):
            with self.subTest(other=other):
                reading = status(("node-a", 6, other), ("node-b", 7, True))
                self.assertEqual(
                    self.served(reading, last("node-a", 6, held=1)),
                    ("node-b", 7, Source.HOLDER, True),
                )

    def test_the_holder_going_silent_leaves_its_last_answer_and_the_time_of_it(self) -> None:
        reading = status(("node-a", 6, SILENT), ("node-b", 7, False))
        said = (last("node-a", 5, answered=60, held=60), last("node-b", 7, answered=0, held=90))
        self.assertEqual(self.served(reading, *said), ("node-a", 5, Source.LAST_HOLDER, False))
        found = read(reading, *said).served
        self.assertEqual(found and found.said_at, NOW - timedelta(minutes=60))

    def test_nobody_holding_it_shows_the_last_owner_never_as_current(self) -> None:
        """The node answers, but what it serves nobody is served: the address is down."""

        reading = status(("node-a", 6, False), ("node-b", 7, False))
        self.assertEqual(
            self.served(reading, last("node-a", 6, held=9), last("node-b", 7, held=5)),
            ("node-b", 7, Source.LAST_HOLDER, False),
        )

    def test_a_version_that_came_after_the_vip_was_lost_was_never_served(self) -> None:
        for answers in (("node-a", 7, False), ("node-a", 7, SILENT)):
            with self.subTest(answers=answers):
                reading = status(answers, ("node-b", 6, False))
                said = (last("node-a", 7, answered=1, held=9, held_on=6), last("node-b", 6))
                state = read(reading, *said)
                self.assertEqual(
                    self.served(reading, *said), ("node-a", 6, Source.LAST_HOLDER, False)
                )
                self.assertEqual(state.served and state.served.commit, "6" * 40)
                self.assertEqual(state.served and state.served.said_at, NOW - timedelta(minutes=9))
                self.assertEqual([node.name for node in state.differing], ["node-a"])

    def test_an_owner_never_confirmed_is_not_made_up(self) -> None:
        for reading in (
            status(("node-a", 6, False), ("node-b", 6, SILENT)),
            status(("node-a", 6, False), ("node-b", 6, None)),
            db.ClusterStatus("alpha", NOW, "unavailable", {}, [], None, "no answer"),
        ):
            state = read(reading, last("node-b", 6))
            self.assertIsNone(state.served)
            self.assertEqual(state.differing, ())

    def test_split_brain_shows_the_one_confirmed_before_it(self) -> None:
        reading = status(("node-a", 6, True), ("node-b", 7, True))
        said = (last("node-a", 6, held=9), last("node-b", 7, held=5))
        self.assertEqual(self.served(reading, *said), ("node-b", 7, Source.ONE_HOLDER, True))
        self.assertEqual([node.name for node in read(reading, *said).differing], ["node-a"])
        self.assertEqual(self.served(reading), ("node-a", 6, Source.ONE_HOLDER, True))

    def test_a_cluster_the_poller_cannot_read_shows_what_was_last_said(self) -> None:
        unread = db.ClusterStatus("alpha", NOW, "unavailable", {}, [], None, "no answer")
        said = (last("node-a", 6, held=60), last("node-b", 5))
        state = read(unread, *said)
        self.assertEqual(self.served(unread, *said), ("node-a", 6, Source.LAST_HOLDER, False))
        self.assertEqual(state.silent, ("node-a", "node-b"))
        self.assertEqual([node.name for node in state.differing], ["node-b"])

    def test_an_old_reading_is_not_current_though_the_holder_answered_in_it(self) -> None:
        reading = status(("node-a", 6, True))
        state = read(reading, now=NOW + timedelta(minutes=5))
        self.assertTrue(state.stale)
        self.assertEqual((state.holder, state.held), ("node-a", None))
        self.assertFalse(state.served and state.served.current)

    def test_a_node_that_never_answered_or_runs_nothing_is_told_apart(self) -> None:
        state = read(status(("node-a", 6, True), ("node-b", None, False), ("node-c", 6, SILENT)))
        self.assertEqual([node.name for node in state.differing], ["node-b"])
        self.assertEqual([node.said_at is None for node in state.nodes], [False, False, True])

    def test_another_cluster_s_nodes_are_not_this_one_s(self) -> None:
        other = db.NodeLastStatus("beta", "node-a", 5, "5" * 40, True, NOW, NOW, 5, "5" * 40)
        self.assertIsNone(read(status(("node-a", 6, SILENT)), other).served)


class TheDashboardAsksHere(unittest.TestCase):
    def test_the_card_the_state_and_the_count_of_addresses_agree(self) -> None:
        for answers in product((True, False, None, SILENT), repeat=2):
            with self.subTest(answers=answers):
                reading = status(*((f"node-{i}", 6, one) for i, one in enumerate(answers)))
                board = dashboard.build_dashboard(
                    ("alpha",), (reading,), now=NOW, stale_after=STALE
                )
                state = read(reading)
                card = board.clusters[0]
                self.assertEqual((card.vip, card.vip_holder), (state.vip_words, state.holder))
                self.assertEqual(board.active_vips, int(state.holder is not None))
                self.assertEqual(
                    board.vip_tone == "critical", state.vip_state is VipState.SPLIT_BRAIN
                )


if __name__ == "__main__":
    unittest.main()
