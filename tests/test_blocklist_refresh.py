"""The refresh pass: what is fetched, what is kept, what each cluster gets (B500)."""

from __future__ import annotations

import datetime as dt
import ipaddress
import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from haprion import blocklist_refresh, blocklist_store, blocklists
from haprion.blocklist_refresh import ClusterTarget
from haprion.blocklist_store import ListState, Stored

NOW = dt.datetime(2026, 11, 10, 6, 0, tzinfo=dt.UTC)


def _stored(
    name: str = "crowdsec",
    every: int = 24,
    excepts: tuple[str, ...] = (),
    url: str = "https://example.com/list.txt",
    secret_revision: int = 1,
    revision: int = 1,
) -> Stored:
    item = blocklists.definition(name=name, url=url, every_hours=every, excepts=excepts)
    return Stored(definition=item, secret="", revision=revision, secret_revision=secret_revision)


class Source:
    def __init__(self, body: bytes = b"192.0.2.0/24\n198.51.100.7\n") -> None:
        self.body = body
        self.error: Exception | None = None
        self.asked: list[str] = []

    def __call__(self, item: blocklists.Definition, secret: str) -> bytes:
        self.asked.append(item.name)
        if self.error is not None:
            raise self.error
        return self.body


class WhenAListIsDue(unittest.TestCase):
    def test_never_fetched_is_due(self) -> None:
        self.assertTrue(blocklist_refresh.due(_stored(), None, NOW))

    def test_a_good_list_waits_its_interval(self) -> None:
        then = (NOW - dt.timedelta(hours=5)).isoformat()
        state = ListState(fetched_at=then, attempted_at=then, source=_stored().source)
        self.assertFalse(blocklist_refresh.due(_stored(every=8), state, NOW))
        self.assertTrue(blocklist_refresh.due(_stored(every=1), state, NOW))

    def test_a_new_source_is_due_whatever_the_interval_says(self) -> None:
        then = (NOW - dt.timedelta(minutes=5)).isoformat()
        state = ListState(fetched_at=then, attempted_at=then, source=_stored().source)
        self.assertFalse(
            blocklist_refresh.due(_stored(excepts=("192.0.2.9",), revision=2), state, NOW)
        )
        for changed in (
            _stored(url="https://example.com/other.txt", revision=2),
            _stored(secret_revision=2, revision=2),
        ):
            self.assertTrue(blocklist_refresh.due(changed, state, NOW))

    def test_a_failed_list_is_tried_again_after_an_hour(self) -> None:
        then = (NOW - dt.timedelta(minutes=61)).isoformat()
        source = _stored().source
        state = ListState(attempted_at=then, failed_at=then, error="refused", source=source)
        self.assertTrue(blocklist_refresh.due(_stored(every=24), state, NOW))
        soon = (NOW - dt.timedelta(minutes=30)).isoformat()
        state = ListState(attempted_at=soon, failed_at=soon, error="refused", source=source)
        self.assertFalse(blocklist_refresh.due(_stored(every=24), state, NOW))


class _PassCase(unittest.TestCase):
    """A state directory and two clusters to write to; no tests of its own."""

    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.state = root / "state"
        self.state.mkdir()
        self.targets = []
        for cluster, groups in (("alpha", {"partner-sites": ("198.51.100.0/24",)}), ("beta", {})):
            directory = root / "certdist" / cluster
            directory.mkdir(parents=True, mode=0o750)
            self.targets.append(
                ClusterTarget(
                    cluster=cluster,
                    directory=directory,
                    groups=groups,
                    uid=os.getuid(),
                    gid=os.getgid(),
                    mode=0o640,
                )
            )
        self.source = Source()

    def _run(self, *stored: Stored, now: dt.datetime = NOW) -> blocklist_refresh.Pass:
        return blocklist_refresh.run(
            stored, self.targets, now, fetch=self.source, state_directory=self.state
        )

    def _file(self, cluster: str, name: str = "crowdsec") -> bytes:
        return (
            self.targets[0].directory.parent / cluster / "blocklists" / f"{name}.lst"
        ).read_bytes()


class APass(_PassCase):
    def test_a_state_file_moved_aside_is_read_as_none_and_written_again(self) -> None:
        """The manual's advice for a state file the next release refuses: only the record is lost."""

        self._run(_stored())
        state_file = self.state / blocklist_store.STATE_FILE
        kept = self._file("alpha")
        state_file.rename(state_file.with_name(state_file.name + ".old"))

        self.assertEqual(blocklist_store.read_state(directory=self.state), {})
        # Every list is due without a record, and the pass writes the file again; a list that
        # cannot be fetched this time is still served from the one kept.
        self.source.error = blocklists.BlocklistError("refused", "down")
        self.assertTrue(blocklist_refresh.due(_stored(), None, NOW))
        result = self._run(_stored(), now=NOW + dt.timedelta(minutes=5))
        self.assertTrue(state_file.is_file())
        self.assertEqual(self.source.asked, ["crowdsec", "crowdsec"])
        self.assertEqual(result.states["crowdsec"].error, "down")
        self.assertEqual(self._file("alpha"), kept)

    def test_each_cluster_gets_the_list_with_its_own_exceptions(self) -> None:
        result = self._run(_stored(excepts=("partner-sites", "192.0.2.128/25")))
        self.assertEqual(self._file("alpha"), b"192.0.2.0/25\n")
        self.assertEqual(self._file("beta"), b"192.0.2.0/25\n198.51.100.7\n")
        self.assertEqual(result.changed_clusters(), {"alpha": ("crowdsec",), "beta": ("crowdsec",)})
        (beta,) = [w for w in result.written if w.cluster == "beta"]
        self.assertEqual(beta.unknown_groups, ("partner-sites",))
        path = self.targets[0].directory / "blocklists" / "crowdsec.lst"
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o640)

    def test_an_unchanged_list_moves_nothing(self) -> None:
        self._run(_stored(every=1))
        later = NOW + dt.timedelta(hours=2)
        self.assertEqual(self._run(_stored(every=1), now=later).changed_clusters(), {})
        self.assertEqual(self.source.asked, ["crowdsec", "crowdsec"])

    def test_an_exception_takes_effect_without_a_fetch(self) -> None:
        self._run(_stored())
        result = self._run(_stored(excepts=("198.51.100.7",)), now=NOW + dt.timedelta(minutes=5))
        self.assertEqual(self.source.asked, ["crowdsec"])
        self.assertEqual(self._file("beta"), b"192.0.2.0/24\n")
        self.assertEqual(set(result.changed_clusters()), {"alpha", "beta"})

    def test_a_changed_url_is_fetched_in_the_same_pass_and_a_changed_token_too(self) -> None:
        self._run(_stored())
        soon = NOW + dt.timedelta(minutes=5)
        self._run(_stored(url="https://example.com/other.txt", revision=2), now=soon)
        self._run(
            _stored(url="https://example.com/other.txt", revision=3, secret_revision=3), now=soon
        )
        self.assertEqual(self.source.asked, ["crowdsec"] * 3)

    def test_a_failed_first_fetch_from_a_new_source_keeps_and_serves_the_old_list(self) -> None:
        # Dropping the file would make the generator refuse every object naming the list.
        self._run(_stored())
        self.source.error = blocklists.BlocklistError("refused", "example.com answered 503")
        moved = _stored(url="https://example.com/other.txt", revision=2)

        result = self._run(moved, now=NOW + dt.timedelta(minutes=5))

        state = result.states["crowdsec"]
        self.assertEqual((state.fetched_at, state.entries), (NOW.isoformat(), 2))
        self.assertIn("example.com answered 503", state.error)
        self.assertIn("the list kept is from the previous source", state.error)
        for target in self.targets:
            self.assertEqual(
                (target.directory / "blocklists" / "crowdsec.lst").read_bytes(),
                b"192.0.2.0/24\n198.51.100.7\n",
            )
        later = self._run(moved, now=NOW + dt.timedelta(hours=2)).states["crowdsec"]
        self.assertIn("the list kept is from the previous source", later.error)

        self.source.error = None
        self.source.body = b"203.0.113.0/24\n"
        fresh = self._run(moved, now=NOW + dt.timedelta(hours=4)).states["crowdsec"]
        self.assertEqual((fresh.error, fresh.entries), ("", 1))

    def test_a_list_made_again_under_a_removed_name_does_not_inherit_the_old_one(self) -> None:
        self._run(_stored())
        self._run(now=NOW + dt.timedelta(minutes=1))
        self.assertIsNone(blocklist_store.kept("crowdsec", directory=self.state))
        self.source.error = blocklists.BlocklistError("refused", "example.com answered 503")

        result = self._run(_stored(), now=NOW + dt.timedelta(minutes=2))

        self.assertEqual(result.written, ())
        for target in self.targets:
            self.assertFalse((target.directory / "blocklists" / "crowdsec.lst").exists())

    def test_a_failed_fetch_keeps_the_last_good_list(self) -> None:
        self._run(_stored(every=1))
        self.source.error = blocklists.BlocklistError("refused", "example.com answered 503")
        later = NOW + dt.timedelta(hours=1)
        result = self._run(_stored(every=1), now=later)
        state = result.states["crowdsec"]
        self.assertEqual(state.fetched_at, NOW.isoformat())
        self.assertEqual(state.failed_at, later.isoformat())
        self.assertEqual(state.error, "example.com answered 503")
        self.assertEqual(state.entries, 2)
        self.assertEqual(self._file("beta"), b"192.0.2.0/24\n198.51.100.7\n")

    def test_an_empty_answer_is_a_failure_not_an_empty_list(self) -> None:
        self._run(_stored(every=1))
        self.source.body = b""
        result = self._run(_stored(every=1), now=NOW + dt.timedelta(hours=1))
        self.assertEqual(result.states["crowdsec"].error, "the list holds no address")
        self.assertEqual(self._file("beta"), b"192.0.2.0/24\n198.51.100.7\n")

    def test_a_list_never_fetched_well_writes_no_file(self) -> None:
        self.source.error = blocklists.BlocklistError(
            "unreachable", "example.com could not be reached"
        )
        result = self._run(_stored())
        self.assertEqual(result.written, ())
        self.assertFalse((self.targets[0].directory / "blocklists" / "crowdsec.lst").exists())

    def test_the_state_of_a_removed_definition_goes(self) -> None:
        self._run(_stored(), _stored(name="drop"))
        result = self._run(_stored(), now=NOW + dt.timedelta(minutes=1))
        self.assertEqual(set(result.states), {"crowdsec"})
        self.assertEqual(set(blocklist_store.read_state(directory=self.state)), {"crowdsec"})

    def test_a_removed_list_leaves_every_clusters_directory(self) -> None:
        self._run(_stored(), _stored(name="drop"))
        self._run(_stored(), now=NOW + dt.timedelta(minutes=1))
        for target in self.targets:
            self.assertEqual(
                sorted(p.name for p in (target.directory / "blocklists").iterdir()),
                ["crowdsec.lst"],
            )

    def test_only_fetches_the_named_list_now(self) -> None:
        self._run(_stored(), _stored(name="drop"))
        blocklist_refresh.run(
            (_stored(), _stored(name="drop")),
            self.targets,
            NOW + dt.timedelta(minutes=1),
            fetch=self.source,
            state_directory=self.state,
            only=("drop",),
        )
        self.assertEqual(self.source.asked, ["crowdsec", "drop", "drop"])

    def test_a_time_without_a_zone_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            self._run(_stored(), now=NOW.replace(tzinfo=None))


if __name__ == "__main__":
    unittest.main()


class HowFarAVersionReaches(unittest.TestCase):
    """Review 26-12-12, A3: more than twice the reach, and more than the floor, is too far."""

    @staticmethod
    def nets(*texts: str) -> tuple[blocklists.Network, ...]:
        return tuple(ipaddress.ip_network(text) for text in texts)

    def test_ipv6_is_counted_in_64s_and_a_long_prefix_is_one(self) -> None:
        self.assertEqual(
            blocklists.reach(self.nets("192.0.2.0/24", "2001:db8::/48", "2001:db8:1::1/128")),
            (256, 65_536 + 1),
        )

    def test_twice_and_the_floor_together_are_too_far(self) -> None:
        kept = self.nets("2001:db8::/48")
        self.assertEqual(
            blocklists.grew_too_far(kept, self.nets("2001:db8::/40")),
            "IPv6 /64 networks grew from 65 536 to 16 777 216",
        )
        # Twice as much, but fewer than the floor more: a small list may double.
        self.assertEqual(
            blocklists.grew_too_far(self.nets("192.0.2.0/25"), self.nets("192.0.2.0/24")), ""
        )
        # Much more, but not twice: a large list growing as it does.
        self.assertEqual(
            blocklists.grew_too_far(self.nets("2001:db8::/40"), self.nets("2001:db8::/39")), ""
        )
        # Smaller is never held: a list that shrinks lets people through, it blocks no one.
        self.assertEqual(blocklists.grew_too_far(self.nets("2001:db8::/40"), kept), "")

    def test_ipv4_is_judged_apart_from_ipv6(self) -> None:
        with mock.patch.object(blocklists, "REACH_FLOOR", 100):
            self.assertEqual(
                blocklists.grew_too_far(
                    self.nets("192.0.2.0/25", "2001:db8::/32"),
                    self.nets("192.0.2.0/24", "198.51.100.0/24", "2001:db8::/32"),
                ),
                "IPv4 addresses grew from 128 to 512",
            )


class AVersionThatGrowsTooFarIsHeld(_PassCase):
    """A3: the last good version stays on the clusters until the new one is accepted."""

    BIG = b"192.0.2.0/24\n198.51.100.0/24\n203.0.113.0/24\n"
    SMALL = b"192.0.2.0/24\n198.51.100.7\n"

    def setUp(self) -> None:
        super().setUp()
        floor = mock.patch.object(blocklists, "REACH_FLOOR", 100)
        floor.start()
        self.addCleanup(floor.stop)
        self._run(_stored(every=1))
        self.later = NOW + dt.timedelta(hours=1)

    def held(self) -> blocklist_refresh.Pass:
        self.source.body = self.BIG
        return self._run(_stored(every=1), now=self.later)

    def test_the_last_good_list_stays_and_the_state_says_how_far_it_grew(self) -> None:
        state = self.held().states["crowdsec"]

        self.assertEqual(self._file("beta"), self.SMALL)
        self.assertEqual(state.fetched_at, NOW.isoformat())
        self.assertEqual((state.attempted_at, state.held_at), (self.later.isoformat(),) * 2)
        self.assertEqual(state.held_reach, "IPv4 addresses grew from 257 to 768")
        self.assertEqual((state.entries, state.held_entries), (2, 3))
        self.assertTrue(blocklist_store.held_path("crowdsec", directory=self.state).exists())

    def test_accept_sends_the_held_version_on_the_next_pass(self) -> None:
        held_at = self.held().states["crowdsec"].held_at
        assert held_at is not None
        blocklist_store.request_accept("crowdsec", held_at, directory=self.state)
        self.source.error = AssertionError("an accepted version is not fetched again")

        state = self._run(_stored(every=1), now=self.later).states["crowdsec"]

        self.assertEqual(self._file("beta"), self.BIG)
        self.assertEqual((state.fetched_at, state.entries), (self.later.isoformat(), 3))
        self.assertIsNone(state.held_at)
        self.assertFalse(blocklist_store.held_path("crowdsec", directory=self.state).exists())

    def test_an_accept_for_a_version_no_longer_held_is_dropped(self) -> None:
        self.held()
        blocklist_store.request_accept("crowdsec", NOW.isoformat(), directory=self.state)

        state = self._run(_stored(every=1), now=self.later).states["crowdsec"]

        self.assertEqual(self._file("beta"), self.SMALL)
        self.assertIsNotNone(state.held_at)
        self.assertEqual(list(self.state.glob("*.accept")), [])

    def test_a_version_nobody_was_shown_is_not_accepted_for_the_one_held(self) -> None:
        """Review 2026-12-22, V03: a pass that died between the held file and the state."""

        held_at = self.held().states["crowdsec"].held_at
        assert held_at is not None
        # The time alone tells two versions apart: they can be as long, and reach as far.
        other = blocklists.parse(self.BIG).networks
        after = (self.later + dt.timedelta(hours=1)).isoformat()
        blocklist_store.hold("crowdsec", other, after, directory=self.state)
        blocklist_store.request_accept("crowdsec", held_at, directory=self.state)

        state = self._run(_stored(every=1), now=self.later).states["crowdsec"]

        self.assertEqual(self._file("beta"), self.SMALL)
        self.assertEqual(state.held_at, held_at)

    def test_a_version_held_by_an_earlier_release_is_accepted(self) -> None:
        held_at = self.held().states["crowdsec"].held_at
        assert held_at is not None
        blocklist_store.held_path("crowdsec", directory=self.state).write_bytes(self.BIG)
        blocklist_store.request_accept("crowdsec", held_at, directory=self.state)

        self._run(_stored(every=1), now=self.later)

        self.assertEqual(self._file("beta"), self.BIG)

    def test_an_accept_stopped_before_its_state_is_finished(self) -> None:
        held_at = self.held().states["crowdsec"].held_at
        assert held_at is not None
        blocklist_store.request_accept("crowdsec", held_at, directory=self.state)
        with (
            mock.patch.object(blocklist_store, "write_state", side_effect=RuntimeError("stopped")),
            self.assertRaises(RuntimeError),
        ):
            self._run(_stored(every=1), now=self.later)

        state = self._run(_stored(every=1), now=self.later).states["crowdsec"]

        self.assertEqual(self._file("beta"), self.BIG)
        self.assertIsNone(state.held_at)

    def test_a_fetch_back_within_reach_replaces_the_held_one(self) -> None:
        self.held()
        self.source.body = b"192.0.2.0/24\n198.51.100.8\n"

        state = self._run(_stored(every=1), now=self.later + dt.timedelta(hours=1)).states[
            "crowdsec"
        ]

        self.assertEqual(self._file("beta"), self.source.body)
        self.assertIsNone(state.held_at)
        self.assertFalse(blocklist_store.held_path("crowdsec", directory=self.state).exists())

    def test_a_new_source_s_first_version_is_not_compared(self) -> None:
        self.source.body = self.BIG
        moved = _stored(every=1, url="https://example.com/other.txt", revision=2)

        state = self._run(moved, now=self.later).states["crowdsec"]

        self.assertIsNone(state.held_at)
        self.assertEqual(self._file("beta"), self.BIG)

    def test_a_removed_list_leaves_no_held_version_behind(self) -> None:
        held_at = self.held().states["crowdsec"].held_at
        assert held_at is not None
        blocklist_store.request_accept("crowdsec", held_at, directory=self.state)

        self._run(now=self.later)

        self.assertEqual(sorted(path.name for path in self.state.iterdir()), ["state.json"])
