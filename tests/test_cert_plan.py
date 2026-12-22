"""The certificate matrix in §6.4, against the same decision module as §6.3.

The plan is explicit that cert-deploy "jämför fingerprints, skippar current, kör
non-owner före owner och använder samma partial, invalid-VIP och manuella
catch-up-semantik som config-deploy". This file is what holds that claim to
account: the ordering, blocking and partial rows are re-run against a
certificate target, so a change that made the two operations behave differently
would fail here rather than be discovered during a certificate rollout.

What is deliberately NOT tested here
------------------------------------
Whether a real node honours any of this. The node-side pull path was inventoried
2026-08-27 (Ö6) and provably cannot yet: it is hardcoded to a single certificate
in both its source path and its validation. These are the rules the rewritten
node script has to satisfy, written down before it is rewritten so that the
rewrite has something to be measured against.
"""

from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from haprion import certificates, exit_codes
from haprion.cluster_status import _certificates
from haprion.deploy_plan import (
    CertificateRef,
    CertificateTarget,
    ClusterObservation,
    NodeObservation,
    Outcome,
    VipState,
    certificate_gaps,
    unverified_certificates,
    without_blocklist_support,
    without_vpatch_support,
)
from tests.plan_harness import drive, pair

WILDCARD = "a" * 64
INTERNAL = "b" * 64
ROTATED = "c" * 64
UNRELATED = "d" * 64

BOTH = CertificateTarget(
    certificates=(
        CertificateRef(id="example-net", fingerprint=WILDCARD),
        CertificateRef(id="example-com", fingerprint=INTERNAL),
    )
)
ONE = CertificateTarget(certificates=(CertificateRef(id="example-net", fingerprint=WILDCARD),))


def node(
    name: str,
    *,
    ok: bool = True,
    owner: bool | None = False,
    certificates: tuple[tuple[str, str], ...] | None = (),
) -> NodeObservation:
    return NodeObservation(
        name=name,
        status_ok=ok,
        owns_vip=owner,
        release_hash=None,
        certificates=certificates,
    )


CURRENT = (("example-com", INTERNAL), ("example-net", WILDCARD))
STALE = (("example-com", INTERNAL), ("example-net", ROTATED))


class FingerprintComparisonTests(unittest.TestCase):
    """Same bytes means nothing to do; different bytes means act."""

    def test_matching_fingerprints_are_skipped_as_current(self) -> None:
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=CURRENT),
            node("node-b", owner=False, certificates=CURRENT),
        )

        trace, outcome, code = drive([state], target=BOTH)

        self.assertEqual(trace, ["skip:node-b", "skip:node-a"])
        self.assertIs(outcome, Outcome.DONE)
        self.assertEqual(code, 0)

    def test_a_rotated_certificate_is_deployed(self) -> None:
        #
        # The renewal case: same id, different bytes. Comparing ids alone would
        # make every renewal a no-op, which is the failure that would go
        # unnoticed until a certificate expired in production.
        #
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=STALE),
            node("node-b", owner=False, certificates=STALE),
        )
        after = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=STALE),
            node("node-b", owner=False, certificates=CURRENT),
        )
        done = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=CURRENT),
            node("node-b", owner=False, certificates=CURRENT),
        )

        trace, outcome, code = drive([state, after, done], target=BOTH)

        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])
        self.assertIs(outcome, Outcome.DONE)
        self.assertEqual(code, 0)

    def test_a_missing_referenced_certificate_is_deployed(self) -> None:
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=(("example-net", WILDCARD),)),
            node("node-b", owner=False, certificates=(("example-net", WILDCARD),)),
        )

        trace, _, _ = drive([state, state, state], target=BOTH)

        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])

    def test_a_node_carrying_no_certificates_is_deployed(self) -> None:
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=()),
            node("node-b", owner=False, certificates=()),
        )

        trace, _, _ = drive([state, state, state], target=BOTH)

        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])


class ReferencedSetTests(unittest.TestCase):
    """Only what the cluster references is compared, and only that."""

    def test_an_unreferenced_certificate_on_the_node_is_ignored(self) -> None:
        #
        # §6.4: cert-deploy syncs the referenced list, it does not make the node
        # match the directory. A node carrying something extra is current, and
        # the extra file is left alone rather than removed - deleting key
        # material a node may still be serving is the worse failure, and nothing
        # here can tell whether it is in use.
        #
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=(*CURRENT, ("other-example", UNRELATED))),
            node("node-b", owner=False, certificates=(*CURRENT, ("other-example", UNRELATED))),
        )

        trace, outcome, _ = drive([state], target=BOTH)

        self.assertEqual(trace, ["skip:node-b", "skip:node-a"])
        self.assertIs(outcome, Outcome.DONE)

    def test_a_cluster_referencing_one_certificate_ignores_the_other(self) -> None:
        #
        # The invariant that matters for a shared distribution directory: a
        # certificate reaches exactly the clusters that reference it. Here the
        # node is missing the one it does not reference, and is still current.
        #
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=(("example-net", WILDCARD),)),
            node("node-b", owner=False, certificates=(("example-net", WILDCARD),)),
        )

        trace, outcome, _ = drive([state], target=ONE)

        self.assertEqual(trace, ["skip:node-b", "skip:node-a"])
        self.assertIs(outcome, Outcome.DONE)


class UnansweredTests(unittest.TestCase):
    """A node that says nothing about certificates is unknown, not empty."""

    def test_a_node_that_reports_nothing_cannot_be_told_apart_as_current(self) -> None:
        observation = node("node-a", certificates=None)

        self.assertIsNone(BOTH.is_current(observation))

    def test_a_node_that_reports_nothing_is_deployed_rather_than_skipped(self) -> None:
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=None),
            node("node-b", owner=False, certificates=None),
        )

        trace, _, _ = drive([state, state, state], target=BOTH)

        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])

    def test_an_empty_list_is_missing_everything_not_unknown(self) -> None:
        self.assertIs(BOTH.is_current(node("node-a", certificates=())), False)


class OrderAndBlockingTests(unittest.TestCase):
    """The §6.3 rows, re-run against a certificate target."""

    def test_the_owner_is_taken_last(self) -> None:
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=STALE),
            node("node-b", owner=False, certificates=STALE),
        )

        trace, _, _ = drive([state, state, state], target=BOTH)

        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])

    def test_split_brain_blocks_and_touches_nothing(self) -> None:
        state = pair(
            VipState.SPLIT_BRAIN,
            node("node-a", owner=True, certificates=STALE),
            node("node-b", owner=True, certificates=STALE),
        )

        trace, outcome, code = drive([state], target=BOTH)

        self.assertEqual(trace, [])
        self.assertIs(outcome, Outcome.BLOCKED)
        self.assertEqual(code, exit_codes.BLOCKED)

    def test_an_unknown_vip_blocks_unless_overridden(self) -> None:
        state = pair(
            VipState.UNKNOWN,
            node("node-a", owner=None, certificates=STALE),
            node("node-b", owner=False, certificates=STALE),
        )

        #
        # Each node's deploy lands; the run's end is judged on that last reading
        # (CR-08), so the fixture says it rather than repeating the first one.
        #
        b_landed = pair(
            VipState.UNKNOWN,
            node("node-a", owner=None, certificates=STALE),
            node("node-b", owner=False, certificates=CURRENT),
        )
        both_landed = pair(
            VipState.UNKNOWN,
            node("node-a", owner=None, certificates=CURRENT),
            node("node-b", owner=False, certificates=CURRENT),
        )

        _, blocked, _ = drive([state], target=BOTH)
        trace, overridden, _ = drive(
            [state, b_landed, both_landed], target=BOTH, allow_vip_unknown=True
        )

        self.assertIs(blocked, Outcome.BLOCKED)
        self.assertIs(overridden, Outcome.DONE)
        # The known standby before the node whose ownership is unknown (review 2026-10-03, F1).
        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])

    def test_an_unreadable_peer_still_reconciles_the_reachable_node(self) -> None:
        state = pair(
            VipState.INCOMPLETE,
            node("node-a", ok=False, owner=None, certificates=None),
            node("node-b", owner=False, certificates=STALE),
        )

        trace, outcome, code = drive([state, state], target=BOTH)

        self.assertEqual(trace, ["skip:node-a", "deploy:node-b"])
        self.assertIs(outcome, Outcome.PARTIAL)
        self.assertEqual(code, 69)

    def test_a_later_run_catches_up_only_the_node_that_is_behind(self) -> None:
        #
        # Manual catch-up: the operator runs the same command again once the
        # missing node is back, and it costs one deploy, not two.
        #
        state = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=STALE),
            node("node-b", owner=False, certificates=CURRENT),
        )
        after = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=CURRENT),
            node("node-b", owner=False, certificates=CURRENT),
        )

        trace, outcome, code = drive([state, after], target=BOTH)

        self.assertEqual(trace, ["skip:node-b", "deploy:node-a"])
        self.assertIs(outcome, Outcome.DONE)
        self.assertEqual(code, 0)

    def test_the_order_is_recomputed_when_the_vip_moves_mid_run(self) -> None:
        #
        # Harness-only in the plan's own words, and still untested in the field:
        # if the address moves after the first node is done, the remaining order
        # is decided from where it is now, not from where it was at the start.
        #
        before = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=True, certificates=STALE),
            node("node-b", owner=False, certificates=STALE),
        )
        moved = pair(
            VipState.SINGLE_OWNER,
            node("node-a", owner=False, certificates=STALE),
            node("node-b", owner=True, certificates=CURRENT),
        )

        trace, _, _ = drive([before, moved, moved], target=BOTH)

        self.assertEqual(trace, ["deploy:node-b", "deploy:node-a"])


class ResultFieldsTests(unittest.TestCase):
    """What the run reports it was aiming at, in the frozen contract's shape."""

    def test_the_target_is_reported_as_the_referenced_list(self) -> None:
        self.assertEqual(
            BOTH.result_fields(),
            {
                "target_certificates": [
                    {"id": "example-net", "fingerprint_sha256": WILDCARD},
                    {"id": "example-com", "fingerprint_sha256": INTERNAL},
                ]
            },
        )


class ASameLeafWithAnotherChainIsAnotherFile(unittest.TestCase):
    """E03: completing the intermediates behind a leaf must reach the nodes."""

    OLD_CHAIN = "1" * 64
    NEW_CHAIN = "2" * 64
    TARGET = CertificateTarget(
        certificates=(CertificateRef(id="example-net", fingerprint=WILDCARD, chain=NEW_CHAIN),)
    )

    def observed(self, chains: tuple[tuple[str, str], ...]) -> NodeObservation:
        return NodeObservation(
            name="node-a",
            status_ok=True,
            certificates=(("example-net", WILDCARD),),
            chains=chains,
        )

    def test_a_node_holding_the_old_chain_is_behind(self) -> None:
        node = self.observed((("example-net", self.OLD_CHAIN),))

        self.assertIs(self.TARGET.is_current(node), False)
        gaps = certificate_gaps(ClusterObservation((node,), VipState.SINGLE_OWNER), self.TARGET)
        self.assertEqual([gap.stale for gap in gaps], [("example-net",)])

    def test_a_node_holding_the_new_chain_is_current(self) -> None:
        node = self.observed((("example-net", self.NEW_CHAIN),))

        self.assertIs(self.TARGET.is_current(node), True)

    def test_a_node_that_reports_no_chain_is_judged_by_the_leaf_as_before(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed(())), True)


class TheChainIsReadFromTheNodesStatus(unittest.TestCase):
    def test_only_the_entries_that_report_one_are_kept(self) -> None:
        from haprion.cluster_status import _chains

        status = {
            "certificates": [
                {"id": "example-net", "fingerprint_sha256": WILDCARD, "chain_sha256": ROTATED},
                {"id": "example-com", "fingerprint_sha256": INTERNAL},
            ]
        }

        self.assertEqual(_chains(status), (("example-net", ROTATED),))
        self.assertEqual(_chains({}), ())


class TheClustersCaFilesCount(unittest.TestCase):
    """B276: a node is current only when it carries the cluster's CA files too."""

    TARGET = CertificateTarget(
        certificates=(CertificateRef(id="example-net", fingerprint=WILDCARD),),
        authorities=(CertificateRef(id="corp-root", fingerprint=ROTATED),),
    )

    def observed(self, authorities: tuple[tuple[str, str], ...] | None) -> NodeObservation:
        return NodeObservation(
            name="node-a",
            status_ok=True,
            certificates=(("example-net", WILDCARD),),
            authorities=authorities,
        )

    def test_the_right_file_is_current(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed((("corp-root", ROTATED),))), True)

    def test_an_older_file_is_behind(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed((("corp-root", UNRELATED),))), False)

    def test_a_node_that_says_nothing_about_ca_files_is_unknown(self) -> None:
        self.assertIsNone(self.TARGET.is_current(self.observed(None)))

    def test_a_cluster_without_ca_files_does_not_ask(self) -> None:
        self.assertIs(ONE.is_current(self.observed(None)), True)

    def test_the_result_names_them_beside_the_certificates(self) -> None:
        self.assertEqual(
            self.TARGET.result_fields()["target_authorities"],
            [{"id": "corp-root", "fingerprint_sha256": ROTATED}],
        )
        self.assertNotIn("target_authorities", ONE.result_fields())


class TheVirtualPatchesCount(unittest.TestCase):
    """B628: one file the refresh timer wrote, judged as a blocklist is."""

    TARGET = CertificateTarget(
        certificates=(CertificateRef(id="example-net", fingerprint=WILDCARD),),
        vpatch_rules=(CertificateRef(id="rules", fingerprint=ROTATED),),
    )

    def observed(self, rules: tuple[tuple[str, str], ...] | None) -> NodeObservation:
        return NodeObservation(
            name="node-a",
            status_ok=True,
            certificates=(("example-net", WILDCARD),),
            vpatch_rules=rules,
        )

    def seen(self, rules: tuple[tuple[str, str], ...] | None) -> ClusterObservation:
        return ClusterObservation(nodes=(self.observed(rules),), vip_state=VipState.SINGLE_OWNER)

    def test_only_the_same_file_is_current(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed((("rules", ROTATED),))), True)
        self.assertIs(self.TARGET.is_current(self.observed((("rules", UNRELATED),))), False)
        self.assertIs(self.TARGET.is_current(self.observed(())), False)

    def test_a_node_package_from_before_it_is_judged_on_the_rest(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed(None)), True)
        self.assertEqual(without_vpatch_support(self.seen(None), self.TARGET), ("node-a",))
        self.assertEqual(without_vpatch_support(self.seen(()), self.TARGET), ())
        self.assertEqual(without_vpatch_support(self.seen(None), ONE), ())

    def test_a_node_without_the_file_stops_a_configuration_deploy(self) -> None:
        (gap,) = certificate_gaps(self.seen(()), self.TARGET)

        self.assertIs(gap.as_dict()["missing_vpatch_rules"], True)
        self.assertIn("missing the virtual patches", gap.describe())

    def test_an_older_file_does_not_stop_one(self) -> None:
        self.assertEqual(certificate_gaps(self.seen((("rules", UNRELATED),)), self.TARGET), ())

    def test_the_manager_reads_the_file_the_refresh_wrote(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertEqual(certificates.read_vpatch_rules(root), ())
            (root / "vpatch").mkdir()
            (root / "vpatch" / "rules.conf").write_bytes(b"SecRule A\n")
            digest = hashlib.sha256(b"SecRule A\n").hexdigest()
            self.assertEqual(
                certificates.read_vpatch_rules(root),
                (CertificateRef(id="rules", fingerprint=digest),),
            )

    def test_the_result_names_the_file(self) -> None:
        self.assertEqual(
            self.TARGET.result_fields()["target_vpatch_rules"],
            [{"id": "rules", "fingerprint_sha256": ROTATED}],
        )
        self.assertNotIn("target_vpatch_rules", ONE.result_fields())


class TheClustersBlocklistsCount(unittest.TestCase):
    """B500: a node is current only when it carries every list the manager wrote for the cluster."""

    TARGET = CertificateTarget(
        certificates=(CertificateRef(id="example-net", fingerprint=WILDCARD),),
        blocklists=(CertificateRef(id="crowdsec", fingerprint=ROTATED),),
    )

    def observed(self, blocklists: tuple[tuple[str, str], ...] | None) -> NodeObservation:
        return NodeObservation(
            name="node-a",
            status_ok=True,
            certificates=(("example-net", WILDCARD),),
            blocklists=blocklists,
        )

    def test_the_right_file_is_current(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed((("crowdsec", ROTATED),))), True)

    def test_an_older_or_missing_file_is_behind(self) -> None:
        self.assertIs(self.TARGET.is_current(self.observed((("crowdsec", UNRELATED),))), False)
        self.assertIs(self.TARGET.is_current(self.observed(())), False)

    def test_a_node_that_says_nothing_about_blocklists_is_judged_on_its_certificates(self) -> None:
        # An older node package cannot carry them; asking for them would fail every deploy.
        self.assertIs(self.TARGET.is_current(self.observed(None)), True)
        stale = NodeObservation(
            name="node-a", status_ok=True, certificates=(("example-net", UNRELATED),)
        )
        self.assertIs(self.TARGET.is_current(stale), False)

    def test_such_a_node_is_refused_for_a_release_that_names_a_list(self) -> None:
        observation = ClusterObservation(
            nodes=(self.observed(None), self.observed(())), vip_state=VipState.SINGLE_OWNER
        )

        self.assertEqual(without_blocklist_support(observation, self.TARGET), ("node-a",))
        self.assertEqual(unverified_certificates(observation, self.TARGET), ())

    def test_a_release_that_names_no_list_does_not_ask_whether_a_node_can_carry_one(self) -> None:
        observation = ClusterObservation(
            nodes=(self.observed(None),), vip_state=VipState.SINGLE_OWNER
        )

        self.assertEqual(without_blocklist_support(observation, ONE), ())

    def test_a_cluster_without_blocklists_does_not_ask(self) -> None:
        self.assertIs(ONE.is_current(self.observed(None)), True)

    def test_the_result_names_them(self) -> None:
        self.assertEqual(
            self.TARGET.result_fields()["target_blocklists"],
            [{"id": "crowdsec", "fingerprint_sha256": ROTATED}],
        )
        self.assertNotIn("target_blocklists", ONE.result_fields())

    def test_the_node_reports_them_from_their_own_key(self) -> None:
        status = {"blocklists": [{"id": "crowdsec", "fingerprint_sha256": ROTATED}, {"id": "x"}]}
        self.assertEqual(_certificates(status, "blocklists"), (("crowdsec", ROTATED),))
        self.assertIsNone(_certificates({}, "blocklists"))

    def test_a_node_missing_a_list_stops_a_configuration_deploy(self) -> None:
        observation = ClusterObservation(
            nodes=(self.observed(()),), vip_state=VipState.SINGLE_OWNER
        )
        (gap,) = certificate_gaps(observation, self.TARGET)
        self.assertEqual(gap.missing_blocklists, ("crowdsec",))
        self.assertEqual(gap.as_dict()["missing_blocklists"], ["crowdsec"])
        self.assertIn("missing blocklist crowdsec", gap.describe())

    def test_an_older_list_does_not_stop_one(self) -> None:
        observation = ClusterObservation(
            nodes=(self.observed((("crowdsec", UNRELATED),)),), vip_state=VipState.SINGLE_OWNER
        )
        self.assertEqual(certificate_gaps(observation, self.TARGET), ())

    def test_the_manager_reads_each_file_the_refresh_wrote(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            self.assertEqual(certificates.read_blocklists(root), ())
            (root / "blocklists").mkdir()
            (root / "blocklists" / "crowdsec.lst").write_bytes(b"192.0.2.0/24\n")
            (root / "blocklists" / ".haprion-tmp.lst").write_bytes(b"x")
            (root / "blocklists" / "notes.txt").write_bytes(b"x")
            self.assertEqual(
                certificates.read_blocklists(root),
                (
                    CertificateRef(
                        id="crowdsec", fingerprint=hashlib.sha256(b"192.0.2.0/24\n").hexdigest()
                    ),
                ),
            )


if __name__ == "__main__":
    unittest.main()
