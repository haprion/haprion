"""The install test's opt-in scenarios (B481) and its runs side by side: what can be held to without containers."""

from __future__ import annotations

import contextlib
import importlib.machinery
import importlib.util
import io
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from haprion import generate, proxy_model, status_collect
from haprion.cli import objects_apply

BASE = Path(__file__).resolve().parents[1]


def load_install_test(case: unittest.TestCase) -> Any:
    loader = importlib.machinery.SourceFileLoader(
        "install_test_scenarios", str(BASE / "tools/install-test")
    )
    spec = importlib.util.spec_from_loader("install_test_scenarios", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["install_test_scenarios"] = module
    case.addCleanup(sys.modules.pop, "install_test_scenarios", None)
    loader.exec_module(module)
    return module


class TheScenariosAreOptIn(unittest.TestCase):
    def install_test(self) -> Any:
        return load_install_test(self)

    def test_a_disk_the_collector_would_not_fetch_on_is_said_before_the_run(self) -> None:
        """26-12-22: the run failed at the traffic log, over the host's own full disk."""

        from haprion import traffic_collector

        tool = self.install_test()
        self.assertEqual(tool.COLLECTOR_FREE_SHARE, traffic_collector.FREE_SHARE)
        asked = mock.Mock(stdout="/srv/containers\n")
        for free, one, two in ((9, True, False), (13, True, True), (8, False, False)):
            space = mock.Mock(f_blocks=46, f_frsize=tool.GIB, f_bavail=free)
            with (
                self.subTest(free=free),
                mock.patch.object(tool.subprocess, "run", return_value=asked),
                mock.patch.object(tool.os, "statvfs", return_value=space),
            ):
                self.assertEqual(tool.storage_problem(1) == "", one)
                self.assertEqual(tool.storage_problem(2) == "", two)
                if not one:
                    self.assertIn("8.0 GiB free under /srv/containers", tool.storage_problem(1))

    def test_there_are_four_and_a_release_run_starts_no_machine_limited(self) -> None:
        tool = self.install_test()

        self.assertEqual(sorted(tool.SCENARIOS), ["drain", "faults", "readdress", "scale"])
        with tempfile.TemporaryDirectory() as raw:
            run = tool.Run(tool.DISTRIBUTIONS["debian13"], Path(raw))
        self.assertEqual(run.limits, {})

    def test_the_drain_scenario_rests_on_the_products_names(self) -> None:
        """B610: the backend it reads, the commands it runs and the files it removes are the product's."""

        tool = self.install_test()
        source = (BASE / "tools/install-test").read_text()
        proxy = proxy_model.load_proxy("shop", tool.OBJECT.format(backend="198.51.100.10").encode())
        helper = (BASE / "install/node/haprion-server-state").read_text()
        cli = (BASE / "src/haprion/cli/server_state.py").read_text()

        self.assertEqual(generate.backend_name(proxy, "web"), "web")
        self.assertIn("show servers state web", source)
        self.assertIn("haprion-server-state -c <cluster> -o <object> <ready|drain|maint>", cli)
        self.assertIn('argv == ["after-reload"]', helper)
        self.assertIn('"unapplied", "--json"', helper)
        # No policy-rc.d on the nodes before the package is upgraded: with it invoke-rc.d
        # does not reload (measured 26-12-19), and the scenario would pass without a reload.
        self.assertLess(
            source.index("rm -f /usr/sbin/policy-rc.d", source.index("def drain_steps")),
            source.index("apt-get install -y -q --no-install-recommends curl"),
        )
        self.assertIn("the worker is replaced", source)
        self.assertEqual(
            (tool.HAPROXY_BEFORE, tool.HAPROXY_AFTER),
            ("3.4.9-1ppa1~resolute", "3.4.10-1ppa1~resolute"),
        )

    def test_the_move_to_the_next_branch_is_the_manuals_own_commands(self) -> None:
        commands = self.install_test().manual_move()

        self.assertEqual(commands[0], "cd /etc/apt")
        self.assertEqual(commands[-1], "apt install haproxy")
        self.assertIn("haproxy-3.4.sources", commands[1])
        self.assertFalse([line for line in commands if "sudo" in line])

    def test_the_admin_socket_snippet_the_drain_scenario_runs_on_the_nodes_answers(self) -> None:
        tool = self.install_test()
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw) / "manager.sock"
            import socket
            import threading

            server = socket.socket(socket.AF_UNIX)
            self.addCleanup(server.close)
            server.bind(str(path))
            server.listen()

            def answer() -> None:
                connection, _ = server.accept()
                with connection:
                    asked = connection.makefile().read()
                    connection.sendall(f"asked: {asked.strip()}\nPid: 7\n".encode())

            thread = threading.Thread(target=answer)
            thread.start()
            snippet = tool.ADMIN_ASK.replace("/run/haproxy/manager.sock", str(path))
            done = subprocess.run(  # the interpreter running this test, the tool's own snippet
                [sys.executable, "-I", "-c", snippet, "show info"],
                capture_output=True,
                text=True,
                check=True,
                timeout=20,
            )
            thread.join(timeout=20)

        self.assertEqual(done.stdout, "asked: show info\nPid: 7\n\n")

    def test_a_reload_that_moves_the_address_or_misses_the_check_fails_the_step(self) -> None:
        tool = self.install_test()
        quiet = (
            "Nov 06 12:00:01 node-a systemd[1]: Reloading keepalived.service\n"
            "Nov 06 12:00:02 node-a Keepalived_vrrp[9]: Sending gratuitous ARP on eth0\n"
        )
        self.assertEqual(tool.keepalived_signs(quiet), [])
        self.assertEqual(tool.keepalived_trouble("node-a", tool.keepalived_signs(quiet)), [])

        moved = (
            "Nov 06 12:00:03 node-a Keepalived_vrrp[9]: (alpha) Entering FAULT STATE\n"
            "Nov 06 12:00:04 node-b Keepalived_vrrp[9]: (alpha) Entering MASTER STATE\n"
        )
        signs = tool.keepalived_signs(moved)
        self.assertEqual(len(signs), 2)
        self.assertEqual(len(tool.keepalived_trouble("node-a", signs)), 2)

        missed = "Nov 06 12:00:03 node-a Keepalived_vrrp[9]: VRRP_Script(own_address) failed (exited with status 1)\n"
        self.assertEqual(len(tool.keepalived_trouble("node-a", tool.keepalived_signs(missed))), 1)
        # The first miss, before `fall` is reached (keepalived's words, measured
        # 26-11-06), and a check past its time (not measured: any line naming
        # the check and a timeout).
        for first in (
            "Nov 06 12:00:03 node-a Keepalived_vrrp[9]: Script `own_address` now returning 1\n",
            "Nov 06 12:00:03 node-a Keepalived_vrrp[9]: Process [77] (own_address) timed out\n",
        ):
            self.assertEqual(
                len(tool.keepalived_trouble("node-a", tool.keepalived_signs(first))), 1
            )
        passed = "Nov 06 12:00:05 node-a Keepalived_vrrp[9]: VRRP_Script(own_address) succeeded\n"
        self.assertEqual(tool.keepalived_trouble("node-a", tool.keepalived_signs(passed)), [])

    def test_the_scale_reload_step_reads_keepalived_on_both_nodes(self) -> None:
        text = (BASE / "tools/install-test").read_text()
        start = text.index("    def reloaded() -> None:")
        body = text[start : text.index('    step("HAProxy reloads on each node', start)]

        self.assertIn("journalctl -u keepalived --since", body)
        self.assertIn("keepalived_trouble", body)
        self.assertIn("for role in NODES", body)

    def test_a_scenario_installs_packages_and_nothing_else(self) -> None:
        text = (BASE / "tools/install-test").read_text()
        start = text.index("    if args.scenario and not args.packages:")

        self.assertIn('parser.error("--scenario installs --packages")', text[start : start + 200])

    def test_the_scale_scenario_holds_the_machines_to_the_documented_sizes(self) -> None:
        tool = self.install_test()
        install = (BASE / "docs/install.md").read_text()

        self.assertIn(
            "| Manager | one | Ubuntu 26.04 or Debian 13, amd64 | 2 vCPU, 4 GB memory |", install
        )
        self.assertEqual(tool.MANAGER_SIZE, ("--cpus", "2", "--memory", "4g"))
        self.assertEqual(tool.Scale().manager(), tool.MANAGER_SIZE)
        self.assertEqual(tool.Scale().node(), tool.NODE_SIZE)
        self.assertEqual(tool.Scale().objects, 10_000)
        self.assertIn("| HAProxy node |", install)
        self.assertEqual(tool.NODE_SIZE, ("--cpus", "1", "--memory", "1g"))

    def test_the_objects_it_generates_are_ones_the_product_accepts(self) -> None:
        """The generator's output, light and heavy, through the checks `haprion-objects apply` makes."""

        tool = self.install_test()
        for kind, servers in (("light", 3), ("heavy", 10)):
            with self.subTest(kind), tempfile.TemporaryDirectory() as raw:
                subprocess.run(  # the interpreter running this test, a script of the tool's own
                    [sys.executable, "-I", "-", "198.51.100.10", "25", raw, kind],
                    input=tool.SCALE_GENERATE,
                    text=True,
                    check=True,
                )
                documents = objects_apply.read_files([raw])
                plan = objects_apply.plan_apply(documents, {}, prune=False)
                #
                # And what the generator refuses of one object (26-11-06: the
                # heavy one sent two rewrites to one pool, and `apply --check`
                # refused it in the lab).
                #
                for name, document in sorted(documents.items())[:3]:
                    proxy = proxy_model.load_proxy(name, document.encode())
                    generate._rewrites_per_backend(proxy)

                self.assertEqual(len(documents), 25)
                self.assertEqual(len(plan.added), 25)
                self.assertEqual(sorted(documents)[:2], ["s0", "s1"])
                self.assertEqual(documents["s7"].count("port: "), servers)
                self.assertIn(kind, tool.COUNTERS_PER_OBJECT)

    def test_the_sizes_are_for_the_scale_scenario_only(self) -> None:
        tool = self.install_test()
        asked = ["install-test", "--packages", "/nowhere", "--no-upgrade"]
        for extra in (
            ["--objects", "2500"],
            ["--manager-cpus", "4"],
            ["--scenario", "faults", "--object-kind", "heavy"],
            ["--scenario", "scale", "--objects", "10"],
            ["--scenario", "scale", "--manager-memory", "8G"],
            ["--node-memory", "2g"],
            ["--scenario", "scale", "--node-cpus", "0"],
        ):
            with (
                self.subTest(extra),
                mock.patch.object(sys, "argv", [*asked, *extra]),
                mock.patch("sys.stderr"),
                self.assertRaises(SystemExit) as refused,
            ):
                tool.main()
            self.assertEqual(refused.exception.code, 2)

    def test_the_fake_provider_and_the_sampler_are_python(self) -> None:
        tool = self.install_test()

        for source in (tool.FAKE_IDP, tool.SAMPLER, tool.SCALE_GENERATE):
            compile(source, "<scenario>", "exec")
        self.assertIn(f":{tool.IDP_PORT}", tool.IDP_ISSUER)
        self.assertNotIn("@PORT@", tool.FAKE_IDP)

    def test_the_readings_agree_only_when_all_three_say_the_same(self) -> None:
        tool = self.install_test()

        def seen(cli: int, ui: int, own: int, state: str = "converged") -> dict[str, Any]:
            nodes = {"node-a": 4, "node-b": 4}
            return {
                "cli": {"target": 4, "nodes": {**nodes, "node-b": cli}, "state": state},
                "ui": {"target": 4, "nodes": {**nodes, "node-b": ui}, "state": state},
                "nodes": {**nodes, "node-b": own},
            }

        self.assertTrue(tool.agreed(seen(4, 4, 4)))
        self.assertFalse(tool.agreed(seen(3, 4, 4)))
        self.assertFalse(tool.agreed(seen(4, 3, 4)))
        self.assertFalse(tool.agreed(seen(4, 4, 3)))
        self.assertTrue(tool.agreed(seen(3, 3, 3, state="behind")))

    def test_a_dated_partition_is_left_out_also_when_its_name_was_cut_short(self) -> None:
        tool = self.install_test()
        for name in (
            "traffic_log_20261106",
            "metric_backend_member_202611",
            "traffic_log_20261106_client",
            "metric_backend_member_2026110_cluster_backend_member_obser_idx1",
            "metric_backend_member_2026121_cluster_backend_member_observ_idx",
        ):
            with self.subTest(name=name):
                self.assertTrue(tool.DATED.search(name))
        for name in ("traffic_log", "metric_backend_member_read", "job_cluster_idx", "app_user"):
            with self.subTest(name=name):
                self.assertIsNone(tool.DATED.search(name))

    def test_the_release_states_it_waits_for_are_ones_the_product_says(self) -> None:
        # The faults run of 26-11-06 waited for "current", a word the status
        # never says, and failed on a converged cluster.
        text = (BASE / "tools/install-test").read_text()
        target = object()
        said = {
            status_collect._release_state([], None),
            status_collect._release_state([{"current": True}], target),  # type: ignore[arg-type]
            status_collect._release_state([{"current": False}], target),  # type: ignore[arg-type]
            status_collect._release_state(
                [{"current": None}, {"current": True}],
                target,  # type: ignore[arg-type]
            ),
        }
        waited = set(re.findall(r'\["(?:cli|ui)"\]\["state"\] [!=]= "(\w+)"', text))

        self.assertEqual(said, {"unknown", "converged", "behind", "incomplete"})
        self.assertTrue(waited)
        self.assertLessEqual(waited, said)

    def test_the_combined_fault_steps_follow_the_existing_ones_in_order(self) -> None:
        tool = self.install_test()
        titles: list[str] = []
        with tempfile.TemporaryDirectory() as raw:
            scenario = tool.Scenario(
                tool.Run(tool.DISTRIBUTIONS["debian13"], Path(raw)),
                lambda title, _action: titles.append(title),
            )
            tool.faults_steps(scenario)

        wanted = [
            "a deploy cut",
            "the break-glass admin turns it off",
            "an administrator for the Jobs page",
            "(backup, run) the older backup put back",
            "(backup, run) run on the Jobs page",
            "(deploy, discard) the older backup put back",
            "(deploy, discard) discard on the Jobs page",
            "drain pauses the queue",
            "under the pause recovery puts the job back",
            "the pause lifted",
            "HAProxy reload made to fail",
            "the activation fails on that node",
            "still has its previous release",
            "a plain deploy converges both nodes",
        ]
        places = [
            next(index for index, title in enumerate(titles) if needle in title)
            for needle in wanted
        ]
        self.assertEqual(places, sorted(places))
        self.assertEqual(len(set(places)), len(places))

    def test_the_fault_that_stops_a_reload_clears_haproxys_own_and_sorts_before_the_slow_one(
        self,
    ) -> None:
        tool = self.install_test()
        lines = tool.FAULT_RELOAD_UNIT.splitlines()

        self.assertEqual(lines, ["[Service]", "ExecReload=", "ExecReload=/bin/false"])
        self.assertEqual(tool.FAULT_RELOAD.parent, tool.SLOW_RELOAD.parent)
        self.assertLess(tool.FAULT_RELOAD.name, tool.SLOW_RELOAD.name)

    def test_the_waits_are_the_workers_own_numbers(self) -> None:
        tool = self.install_test()
        source = (BASE / "ui/src/haprion_ui/worker.py").read_text()

        for name, constant in (
            ("IDLE_SECONDS", tool.WORKER_IDLE_SECONDS),
            ("LEASE_SECONDS", tool.WORKER_LEASE_SECONDS),
        ):
            match = re.search(rf"^{name} = (\d+)$", source, re.M)
            self.assertIsNotNone(match, name)
            assert match is not None
            self.assertEqual(int(match.group(1)), constant, name)

    def test_the_commands_and_words_the_combined_faults_rest_on_are_the_products(self) -> None:
        backup = (BASE / "install/platform/bin/haprion-backup").read_text()
        drain = (BASE / "install/platform/bin/haprion-drain").read_text()
        pull = (BASE / "install/node/haprion-pull-deploy").read_text()
        status = (BASE / "src/haprion/cli/status.py").read_text()
        ahead = (BASE / "src/haprion/cluster_status.py").read_text()
        dashboard = (BASE / "ui/src/haprion_ui/pages/dashboard.py").read_text()
        worker = (BASE / "ui/src/haprion_ui/worker.py").read_text()
        tool = (BASE / "tools/install-test").read_text()

        # The restore holds the waiting jobs and says which, in the words the step reads.
        self.assertIn('log "held for an admin on Jobs: ${jobs}"', backup)
        self.assertIn("backup restore", tool)
        # Drain says it is quiet in the words the step waits for.
        self.assertIn('log "  no job is running"', drain)
        self.assertIn("lease_until > statement_timestamp()", drain)
        # Run and Discard are a web form post with a `decision` field.
        self.assertIn('@router.post("/jobs/{job_id}/held")', dashboard)
        self.assertIn('{"run", "discard"}', dashboard)
        self.assertIn('"held_discarded"', worker)
        self.assertIn('"answer_kept"', worker)
        # A node that cannot go back keeps its marker; the CLI says so.
        self.assertIn("could not be returned", pull)
        self.assertIn("(( ! restored )) || settle_incomplete", pull)
        self.assertIn("INCOMPLETE - a step after the reload failed", status)
        self.assertIn("which this manager has no record of", ahead)
        self.assertIn(
            "the deploy trigger failed on", (BASE / "src/haprion/deploy_run.py").read_text()
        )
        self.assertIn("/var/lib/haprion/pull-deploy.incomplete", pull)

    def test_the_table_has_a_row_per_measurement_and_a_column_per_machine(self) -> None:
        tool = self.install_test()
        with tempfile.TemporaryDirectory() as raw:
            scenario = tool.Scenario(tool.Run(tool.DISTRIBUTIONS["debian13"], Path(raw)), None)
        scenario.measurements.append(tool.Measured("apply", 12.34, {"mgr": (2 * 1048576, 1048576)}))
        scenario.measurements.append(
            tool.Measured("deploy", 5.0, {"mgr": (1048576, 1048576), "node-a": (3145728, 2097152)})
        )

        lines = scenario.table().splitlines()

        self.assertIn("mgr MiB", lines[0])
        self.assertIn("node-a MiB", lines[0])
        self.assertIn("apply", lines[2])
        self.assertIn("12.3", lines[2])
        self.assertIn("1 (2)", lines[2])
        self.assertIn("2 (3)", lines[3])


class TheDistributionsRunSideBySideWhenTheHostHasRoom(unittest.TestCase):
    """Pass J (26-11-15): debian13 and ubuntu26.04 at the same time, each in its own process."""

    def install_test(self) -> Any:
        return load_install_test(self)

    def test_room_for_both_is_cpus_and_memory_for_both(self) -> None:
        tool = self.install_test()
        cpus, mib = tool.RUN_CPUS, tool.RUN_MIB
        self.assertGreater(cpus, 0)
        self.assertGreater(mib, 0)
        for have_cpus, have_mib, said in (
            (2 * cpus, 2 * mib, ""),
            (2 * cpus - 1, 2 * mib, f"{2 * cpus - 1} CPUs, {2 * cpus} needed"),
            (2 * cpus, 2 * mib - 1, f"{2 * mib - 1} MiB available, {2 * mib} needed"),
        ):
            with (
                self.subTest(cpus=have_cpus, mib=have_mib),
                mock.patch.object(tool.os, "sched_getaffinity", return_value=set(range(have_cpus))),
                mock.patch.object(tool, "available_mib", return_value=have_mib),
                mock.patch.object(tool, "storage_problem", return_value=""),
            ):
                self.assertEqual(tool.in_turn_because(2), said)

    def test_the_host_s_memory_is_read_as_the_kernel_gives_it(self) -> None:
        tool = self.install_test()
        self.assertGreater(tool.available_mib(), 0)

    def run_side_by_side(self, outputs: dict[str, tuple[str, int]]) -> tuple[int, str, list[Any]]:
        tool = self.install_test()
        started: list[Any] = []

        class Child:
            def __init__(self, command: list[str], *, stdout: Any, **_: Any) -> None:
                started.append(command)
                said, self.returncode = outputs[command[command.index("--distribution") + 1]]
                stdout.write(said.encode())

            def poll(self) -> int:
                return self.returncode

        printed = io.StringIO()
        with (
            tempfile.TemporaryDirectory() as raw,
            mock.patch.object(tool.subprocess, "Popen", Child),
            mock.patch.object(tool.time, "sleep"),
            mock.patch.object(
                tool.sys, "argv", ["install-test", "--packages", "p", "--no-upgrade"]
            ),
            contextlib.redirect_stdout(printed),
        ):
            code = tool.side_by_side(list(outputs), Path(raw))
        return code, printed.getvalue(), started

    def test_each_run_is_this_tool_for_one_distribution_with_the_same_logs(self) -> None:
        code, _, started = self.run_side_by_side(
            {
                "debian13": ("\n  debian13: PASSED\n", 0),
                "ubuntu26.04": ("\n  ubuntu26.04: PASSED\n", 0),
            }
        )
        self.assertEqual(code, 0)
        for command, name in zip(started, ("debian13", "ubuntu26.04"), strict=True):
            self.assertEqual(command[2:5], ["--packages", "p", "--no-upgrade"])
            self.assertEqual(command[5:7], ["--distribution", name])
            self.assertEqual(command[7], "--logs")

    def test_the_results_are_both_runs_and_a_run_that_said_none_failed(self) -> None:
        code, printed, _ = self.run_side_by_side(
            {
                "debian13": (
                    "  [debian13  1] a step ... ok (1 s)\n\n  debian13: PASSED\n"
                    "  debian13 upgrade: FAILED\n",
                    1,
                ),
                "ubuntu26.04": ("Traceback (most recent call last):\n", 1),
            }
        )
        self.assertEqual(code, 1)
        summary = printed[printed.rindex("\n\n") :].split("\n")
        self.assertEqual(
            [line for line in summary if line],
            [
                "  debian13: PASSED",
                "  debian13 upgrade: FAILED",
                "  ubuntu26.04: FAILED (exited 1 before its result)",
            ],
        )
        self.assertIn("[debian13  1] a step ... ok", printed)

    def test_a_run_that_exits_badly_fails_the_whole_though_it_said_passed(self) -> None:
        code, _, _ = self.run_side_by_side(
            {"debian13": ("  debian13: PASSED\n", 1), "ubuntu26.04": ("  ubuntu26.04: PASSED\n", 0)}
        )
        self.assertEqual(code, 1)


if __name__ == "__main__":
    unittest.main()
