#!/usr/bin/env python3

from __future__ import annotations

import json
import sys
from collections.abc import Callable, Sequence
from copy import deepcopy
from datetime import datetime
from pathlib import Path
from urllib.parse import urljoin

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from haprion import backup_schedule, file_state, tls_policy

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_DIR = ROOT / "schemas" / "v1"
FIXTURE_ROOT = ROOT / "fixtures"
STATUS_SCHEMA_ID = "https://example.com/haprion/schemas/v1/haprion-status.schema.json"


def load_json(path: Path) -> object:
    with path.open("r", encoding="utf-8") as handle:
        return json.load(handle)


def build_registry() -> tuple[Registry, dict[str, object]]:
    registry = Registry()
    schemas: dict[str, object] = {}

    for path in sorted(file_state.glob(SCHEMA_DIR, "*.schema.json")):
        schema = load_json(path)
        if not isinstance(schema, dict) or "$id" not in schema:
            raise AssertionError(f"{path}: schema must be an object with $id")
        Draft202012Validator.check_schema(schema)
        schema_id = str(schema["$id"])
        registry = registry.with_resource(schema_id, Resource.from_contents(schema))
        schemas[schema_id] = schema

    return registry, schemas


def derive_vip_state(nodes: list[dict[str, object]]) -> tuple[list[str], list[str], str]:
    valid_nodes = [node for node in nodes if node["status_ok"] is True]
    owners: list[str] = []
    unknown: list[str] = []

    for node in valid_nodes:
        status = node["status"]
        assert isinstance(status, dict)
        vip = status["vip"]
        assert isinstance(vip, dict)
        owner = vip["owner"]
        if owner is True:
            owners.append(str(node["name"]))
        elif owner is None:
            unknown.append(str(node["name"]))

    if len(valid_nodes) < len(nodes):
        state = "incomplete"
    elif unknown:
        state = "unknown"
    elif not owners:
        state = "no_owner"
    elif len(owners) == 1:
        state = "single_owner"
    else:
        state = "split_brain"

    return owners, unknown, state


def check_release_comparison(nodes: list[object], summary: dict[str, object], path: Path) -> None:
    """Whether a node runs the published release, re-derived rather than believed.

    This is the one part of a status result the manager decides rather than
    forwards, so the contract test derives it independently: a status command
    that got this wrong would send an operator away from a cluster that needed a
    deploy, and it would look correct while doing it.
    """

    target = summary["target"]

    for node in nodes:
        assert isinstance(node, dict)
        current = node["current"]
        status = node["status"] if node["status_ok"] is True else None
        observed = None
        if isinstance(status, dict) and isinstance(status.get("release"), dict):
            observed = status["release"].get("hash")

        if target is None or observed is None:
            expected: object = None
        else:
            assert isinstance(target, dict)
            expected = target["hash"] == observed
        if current != expected:
            raise AssertionError(
                f"{path}: {node['name']} current={current!r}, expected {expected!r}"
            )

    states = [node["current"] for node in nodes if isinstance(node, dict)]
    if target is None:
        expected_state = "unknown"
    elif any(state is None for state in states):
        expected_state = "incomplete" if any(state is not None for state in states) else "unknown"
    elif all(states):
        expected_state = "converged"
    else:
        expected_state = "behind"
    if summary["release_state"] != expected_state:
        raise AssertionError(
            f"{path}: release_state={summary['release_state']!r}, expected {expected_state!r}"
        )


def check_status_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    outcome = document["outcome"]

    if result is None:
        if outcome != "failed":
            raise AssertionError(f"{path}: null result is only valid for failed status")
        return

    assert isinstance(result, dict)
    nodes = result["nodes"]
    summary = result["summary"]
    assert isinstance(nodes, list)
    assert isinstance(summary, dict)

    reachable = sum(node["reachable"] is True for node in nodes)
    valid = sum(node["status_ok"] is True for node in nodes)
    owners, unknown, vip_state = derive_vip_state(nodes)

    expected = {
        "configured_nodes": len(nodes),
        "reachable_nodes": reachable,
        "valid_status_nodes": valid,
        "vip_owner_count": len(owners),
        "vip_owners": owners,
        "vip_unknown_nodes": unknown,
        "vip_state": vip_state,
    }

    for key, value in expected.items():
        if summary[key] != value:
            raise AssertionError(f"{path}: summary.{key}={summary[key]!r}, expected {value!r}")

    cluster = document["cluster"]
    for node in nodes:
        if node["status_ok"] is not True:
            continue
        status = node["status"]
        assert isinstance(status, dict)
        if status["node"] != node["name"]:
            raise AssertionError(f"{path}: node result and node status names differ")
        if status["cluster"] != cluster:
            raise AssertionError(f"{path}: node status cluster differs from envelope")

    check_release_comparison(nodes, summary, path)

    if outcome == "done" and valid != len(nodes):
        raise AssertionError(f"{path}: done requires usable status from every node")
    if outcome == "partial" and not (0 < valid < len(nodes)):
        raise AssertionError(f"{path}: partial requires both usable and unusable node status")
    if outcome == "failed" and valid != 0:
        raise AssertionError(f"{path}: failed status with a result cannot contain usable nodes")


def check_list_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    versions = result["versions"]
    numbers = [entry["version"] for entry in versions]
    if numbers != sorted(numbers, reverse=True) or len(numbers) != len(set(numbers)):
        raise AssertionError(f"{path}: versions must be unique and newest first")
    if result["total_versions"] < len(versions):
        raise AssertionError(f"{path}: total_versions is smaller than returned history")
    current = [entry["version"] for entry in versions if entry["current"]]
    expected = [] if result["current_version"] is None else [result["current_version"]]
    if current != expected:
        raise AssertionError(f"{path}: current marker does not match current_version")


def check_cert_list_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    # A null cluster is the manager's answer (B304): the registry, no listing.
    certificates = (
        result.get("certificates", []) if document["cluster"] is None else result["certificates"]
    )
    identifiers = [certificate["id"] for certificate in certificates]
    if len(identifiers) != len(set(identifiers)):
        raise AssertionError(f"{path}: certificate IDs must be unique")
    for certificate in certificates:
        if certificate["deployable"] and not certificate["valid"]:
            raise AssertionError(f"{path}: an invalid certificate cannot be deployable")
        if certificate["deployable"] and certificate["validation_error"] is not None:
            raise AssertionError(f"{path}: a deployable certificate cannot have a validation error")

    registry = result.get("registry")
    if registry is None:
        return
    entries = registry["certificates"]
    registered = [entry["id"] for entry in entries]
    if len(registered) != len(set(registered)):
        raise AssertionError(f"{path}: a registered certificate is reported twice")

    for entry in entries:
        # Readable means measured. The inert fields exist so an unreadable
        # certificate is still listed, and nothing may read them without
        # checking this flag first.
        if entry["readable"] != (entry["fingerprint_sha256"] is not None):
            raise AssertionError(f"{path}: {entry['id']} is readable without a fingerprint")
        if entry["readable"] and entry["validation_error"] is not None:
            raise AssertionError(f"{path}: {entry['id']} was read and carries a reason it was not")
        if not entry["readable"] and entry["validation_error"] is None:
            raise AssertionError(f"{path}: {entry['id']} could not be read for no stated reason")
        # The shared cluster copy is reported where a cluster reads it, and the
        # question does not apply where none does.
        if bool(entry["targets"]["clusters"]) != (entry["distribution"] is not None):
            raise AssertionError(f"{path}: {entry['id']} reports a copy no cluster reads")
        for receiver in entry["targets"]["receivers"]:
            if receiver["id"] not in registry["receivers"]:
                raise AssertionError(f"{path}: {entry['id']} names unregistered {receiver['id']}")
            # Nothing published cannot be the current version of anything.
            if receiver["published_at"] is None and receiver["current"]:
                raise AssertionError(
                    f"{path}: {entry['id']} is current on an empty {receiver['id']}"
                )


def check_network_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    vips = result["vips"]
    names = [vip["name"] for vip in vips]
    if len(names) != len(set(names)):
        raise AssertionError(f"{path}: VIP names must be unique")
    addresses = [vip["address"] for vip in vips]
    if len(addresses) != len(set(addresses)):
        raise AssertionError(f"{path}: one address may not have two VIP names")
    #
    # The default is what every object that names nothing gets. A default
    # naming a VIP that is not in the table would place those objects nowhere,
    # and the generator would refuse the whole layer rather than one object.
    #
    if result["default_vip"] not in names:
        raise AssertionError(f"{path}: default_vip must name one of this cluster's VIPs")
    source_names = [source["name"] for source in result["sources"]]
    if len(source_names) != len(set(source_names)):
        raise AssertionError(f"{path}: source address names must be unique")
    group_names = [group["name"] for group in result["groups"]]
    if len(group_names) != len(set(group_names)):
        raise AssertionError(f"{path}: group names must be unique")


def check_backup_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    nodes = result["nodes"]
    names = [node["name"] for node in nodes]
    if len(names) != len(set(names)):
        raise AssertionError(f"{path}: backup node names must be unique")
    available_count = 0
    for node in nodes:
        backups = node["backups"]
        versions = [backup["version"] for backup in backups]
        if len(versions) != len(set(versions)):
            raise AssertionError(f"{path}: backup versions must be unique per node")
        if result["limit"] is not None and len(backups) > result["limit"]:
            raise AssertionError(f"{path}: node contains more backups than the requested limit")
        latest = [backup["version"] for backup in backups if backup["latest"]]
        expected_latest = [] if node["latest_version"] is None else [node["latest_version"]]
        if latest != expected_latest:
            raise AssertionError(f"{path}: latest marker does not match latest_version")
        if node["available"]:
            available_count += 1
            if node["error"] is not None:
                raise AssertionError(f"{path}: available backup metadata cannot have an error")
        elif node["error"] is None or backups or node["latest_version"] is not None:
            raise AssertionError(f"{path}: unavailable backup metadata must be empty with an error")
    if document["outcome"] == "done" and available_count != len(nodes):
        raise AssertionError(f"{path}: done requires backup metadata for every node")
    if document["outcome"] == "partial" and not (0 < available_count < len(nodes)):
        raise AssertionError(f"{path}: partial requires available and unavailable node metadata")


def check_inventory_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    proxies = result["proxies"]
    identifiers = [proxy["id"] for proxy in proxies]
    if len(identifiers) != len(set(identifiers)):
        raise AssertionError(f"{path}: proxy IDs must be unique")
    for proxy in proxies:
        if proxy["managed"] != (proxy["source"] == "managed"):
            raise AssertionError(f"{path}: managed flag and source disagree")


def check_objects_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    objects = result["objects"]
    names = [entry["name"] for entry in objects]
    if len(names) != len(set(names)):
        raise AssertionError(f"{path}: object names must be unique")
    for entry in objects:
        #
        # An object that could not be read has no shape to report, and one that
        # could must not carry a problem. The two fields are one answer written
        # twice, and a listing where they disagree is a listing nobody can act
        # on.
        #
        if entry["readable"] != (entry["problem"] is None):
            raise AssertionError(f"{path}: readable and problem disagree")
        if not entry["readable"] and (entry["protocol"] is not None or entry["hostnames"]):
            raise AssertionError(f"{path}: an unreadable object cannot report a shape")
    if result["commit"] is None and objects:
        raise AssertionError(f"{path}: objects cannot be listed without a commit to read them at")


def check_regeneration_semantics(document: dict[str, object], path: Path) -> None:
    """A regeneration is one consistent answer: the outcome and what it carries agree."""

    result = document["result"]
    if result is None:
        return
    assert isinstance(result, dict)
    if result.get("unchanged"):
        if "outcome" in result:
            raise AssertionError(f"{path}: an answer that keeps the held result carries no outcome")
        return
    outcome = result["outcome"]
    if (outcome == "changed") != (result["diff"] is not None):
        raise AssertionError(f"{path}: a diff is carried by a changed result and by no other")
    if outcome == "changed" and not result["files_changed"]:
        raise AssertionError(f"{path}: a changed result names the files that changed")
    if outcome == "changed" and len(result["diff"]["files"]) > result["files_changed"]:
        raise AssertionError(f"{path}: the diff lists more files than changed")
    if (outcome == "refused") != (result["message"] is not None):
        raise AssertionError(f"{path}: a refusal says why, and only a refusal does")
    if outcome == "unpublished" and result["published_commit"] is not None:
        raise AssertionError(f"{path}: nothing published has no commit")
    if outcome != "changed" and (result["objects"] or result["files_changed"]):
        raise AssertionError(f"{path}: only a changed result lists what changed")
    if result["required"] != (outcome == "changed" and bool(result["causes"])):
        raise AssertionError(
            f"{path}: a difference is required exactly when it is changed and a cause says why"
        )


def check_handwritten_semantics(document: dict[str, object], path: Path) -> None:
    """The handwritten reading (B529): each state carries what it says, and the diff only pending files."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a reading that was made carries its result")
        return
    assert isinstance(result, dict)
    state = result["state"]
    if state != "pending" and ({"fingerprint", "pending", "diff"} & set(result)):
        raise AssertionError(f"{path}: only pending files carry a fingerprint, a list and a diff")
    if state == "refused" and not result.get("message"):
        raise AssertionError(f"{path}: a refusal says why")
    if state != "pending":
        return
    paths = [item["path"] for item in result["pending"]]
    if len(set(paths)) != len(paths):
        raise AssertionError(f"{path}: a file is pending once")
    if result["diff"]["commit"] != result["head"]:
        raise AssertionError(f"{path}: the diff is against the version the reading names")
    shown = {item["path"] for item in result["diff"]["files"]}
    if not shown <= set(paths):
        raise AssertionError(f"{path}: the diff shows only pending files")


def check_publish_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    if document["outcome"] == "done" and not result["validation"]["valid"]:
        raise AssertionError(f"{path}: done publish requires successful validation")
    if result["changed"]:
        required = (result["version"], result["hash"], result["published_at"])
        if any(value is None for value in required):
            raise AssertionError(f"{path}: changed publish requires release metadata")
        if not result["deployment_required"] or result["next_command"] is None:
            raise AssertionError(f"{path}: changed publish must require explicit deploy")
    elif result["deployment_required"] or result["next_command"] is not None:
        raise AssertionError(f"{path}: no-op publish must not claim a new deploy is required")


def check_revert_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    if result["changed"]:
        required = (result["new_version"], result["hash"], result["published_at"])
        if any(value is None for value in required):
            raise AssertionError(f"{path}: changed revert requires new release metadata")
        if not result["deployment_required"] or result["next_command"] is None:
            raise AssertionError(f"{path}: changed revert must require explicit deploy")
    else:
        if result["deployment_required"] or result["next_command"] is not None:
            raise AssertionError(f"{path}: no-op revert must not require deploy")


def check_cluster_settings_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    assert isinstance(result, dict)
    targets = result["log_targets"]
    names = [target["name"] for target in targets]
    if names != sorted(set(names)):
        raise AssertionError(f"{path}: log targets are named once each, in name order")
    endpoints = [(target["address"], target["port"]) for target in targets]
    if len(set(endpoints)) != len(endpoints):
        raise AssertionError(f"{path}: two log targets name the same address and port")
    profiles = result.get("tls_profiles") or []
    named = [profile["name"] for profile in profiles]
    if named != sorted(set(named)):
        raise AssertionError(f"{path}: TLS profiles are named once each, in name order")
    for profile in profiles:
        # B572: a profile narrows the catalogue and keeps its order, and holds
        # only the lists its versions use - and every list they use.
        floor, ceiling = tls_policy.VERSIONS[profile["versions"]]
        for key, catalogue, used in (
            ("tls13_suites", tls_policy.TLS_1_3_SUITE_NAMES, ceiling is None),
            ("tls12_ciphers", tls_policy.TLS_1_2_CIPHER_NAMES, floor == "TLSv1.2"),
            ("curves", tls_policy.CURVE_NAMES, profile["curves"] is not None),
        ):
            listed = profile[key] or []
            if bool(listed) != used:
                raise AssertionError(f"{path}: {profile['name']}.{key} does not fit its versions")
            if listed != [name for name in catalogue if name in listed]:
                raise AssertionError(f"{path}: {profile['name']}.{key} is not in catalogue order")
    if not result["stored"] and (
        targets
        or profiles
        or result["metrics"] is not None
        or result["peers"] is not None
        or result.get("acme_challenge") is not None
    ):
        # Nothing stored is nothing set: a reading that reports targets from a
        # file that does not exist describes a configuration nobody published.
        raise AssertionError(f"{path}: settings reported without a stored document")


def check_readings_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    assert isinstance(result, dict)
    # Each reading is its own helper's answer, about this cluster (N2).
    for name, reading in result["reads"].items():
        answer = reading["envelope"]
        if answer is None:
            if reading["exit_code"] == 0:
                raise AssertionError(f"{path}: {name} succeeded without an answer")
            continue
        if answer.get("operation") != name:
            raise AssertionError(f"{path}: the {name} reading answers {answer.get('operation')}")
        if answer.get("cluster") != document["cluster"]:
            raise AssertionError(f"{path}: the {name} reading is about another cluster")


def check_objects_apply_semantics(document: dict[str, object], path: Path) -> None:
    """What `haprion-objects apply` says it did must be one consistent answer (Fas 23)."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done apply says what it did")
        return
    assert isinstance(result, dict)
    lists = ("added", "updated", "removed", "unchanged")
    named = [name for key in lists for name in result[key]]
    if len(named) != len(set(named)):
        raise AssertionError(f"{path}: an object is in one list only")
    acted = any(result[key] for key in ("added", "updated", "removed"))
    if result["changed"] != acted:
        raise AssertionError(f"{path}: changed is whether anything was added, updated or removed")
    if result["check"] and result["versions"]:
        raise AssertionError(f"{path}: --check publishes nothing")
    if result["deployment_required"] and not result["versions"]:
        raise AssertionError(f"{path}: a deploy is owed only for a version published")


def check_network_apply_semantics(document: dict[str, object], path: Path) -> None:
    """One document, so at most one version, and a deploy owed only for one published."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done apply says what it did")
        return
    assert isinstance(result, dict)
    if result["check"] and result["versions"]:
        raise AssertionError(f"{path}: --check publishes nothing")
    published = any(version["changed"] for version in result["versions"])
    if result["deployment_required"] != published:
        raise AssertionError(f"{path}: a deploy is owed exactly when a version was published")
    if published and not result["changed"]:
        raise AssertionError(f"{path}: a published version is a change")


def check_user_apply_semantics(document: dict[str, object], path: Path) -> None:
    """Each account is in one list, and changed is whether any of them was written."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done apply says what it did")
        return
    assert isinstance(result, dict)
    named = [
        *result["created"],
        *(entry["username"] for entry in result["updated"]),
        *result["deleted"],
        *result["unchanged"],
    ]
    if len({name.lower() for name in named}) != len(named):
        raise AssertionError(f"{path}: an account is in one list only")
    if result["changed"] != bool(result["created"] or result["updated"] or result["deleted"]):
        raise AssertionError(f"{path}: changed is whether any account was written")


def check_settings_apply_semantics(document: dict[str, object], path: Path) -> None:
    """changed is whether a section wrote something; a replaced secret is a changed field."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done apply says what it did")
        return
    assert isinstance(result, dict)
    access = result["status_access"]
    if access is not None and not (access["added"] or access["removed"]):
        raise AssertionError(f"{path}: an unchanged address list is null")
    provider = result["oidc"]
    if provider is not None and (provider["sealing"] == "replaced") != (
        "client_secret" in provider["fields"]
    ):
        raise AssertionError(f"{path}: a replaced client secret is a changed field")
    wrote = bool(
        access
        or result["features"]
        or result["virtual_patching"]
        or (provider and (provider["fields"] or provider["enabled"] is not None))
    )
    if result["changed"] != wrote:
        raise AssertionError(f"{path}: changed is whether any setting was written")


def check_user_list_semantics(document: dict[str, object], path: Path) -> None:
    """An account is listed once, whatever the case of its name."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done listing says what it lists")
        return
    assert isinstance(result, dict)
    names = [account["username"].lower() for account in result["accounts"]]
    if len(set(names)) != len(names):
        raise AssertionError(f"{path}: an account is listed once")


def check_user_action_semantics(document: dict[str, object], path: Path) -> None:
    """Each account command says the facts that make its answer mean something."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done account command says what it did")
        return
    assert isinstance(result, dict)
    needs = {
        "add": ("role", "break_glass"),
        "role": ("role", "changed"),
        "break-glass": ("break_glass", "sessions_revoked"),
        "init-admin": ("created",),
        "reset": ("sessions_revoked",),
        "disable": ("sessions_revoked",),
        "revoke": ("sessions_revoked",),
    }
    missing = [key for key in needs.get(str(result["action"]), ()) if key not in result]
    if missing:
        raise AssertionError(f"{path}: {result['action']} also says {', '.join(missing)}")


def check_config_status_semantics(document: dict[str, object], path: Path) -> None:
    """Whether the saved version is the published one is said only where one is published."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done status says what it holds")
        return
    assert isinstance(result, dict)
    published = result["published"]
    if (result["saved_is_published"] is None) != (published["state"] != "published"):
        raise AssertionError(
            f"{path}: saved_is_published is null exactly when nothing is published"
        )
    if result["regeneration"]["outcome"] == "changed" and not {
        "files_changed",
        "required",
    } <= set(result["regeneration"]):
        raise AssertionError(
            f"{path}: a changed regeneration counts its files and says whether it is required"
        )


def check_cert_renew_semantics(document: dict[str, object], path: Path) -> None:
    """A pass is done exactly when nothing in it failed."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done pass says what it ran")
        return
    assert isinstance(result, dict)
    if (document["outcome"] == "done") != (not result["failed"]):
        raise AssertionError(f"{path}: a pass is done exactly when nothing failed")


def check_settings_show_semantics(document: dict[str, object], path: Path) -> None:
    """An address once; sign-in through the provider is on only for a verified provider."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done listing says what it lists")
        return
    assert isinstance(result, dict)
    if len(set(result["status_access"])) != len(result["status_access"]):
        raise AssertionError(f"{path}: an address is listed once")
    provider = result["oidc"]
    if (
        provider is not None
        and provider["enabled"]
        and not (provider["verified"] and provider["issuer"])
    ):
        raise AssertionError(f"{path}: sign-in through the provider needs a verified issuer")


def check_profiles_list_semantics(document: dict[str, object], path: Path) -> None:
    """A profile ID once per kind; only an NDES profile has an endpoint."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done listing says what it lists")
        return
    assert isinstance(result, dict)
    for kind in ("dns", "ndes"):
        ids = [entry["id"] for entry in result[kind]]
        if len(set(ids)) != len(ids):
            raise AssertionError(f"{path}: a {kind} profile is listed once")
    if any("endpoint" in entry for entry in result["dns"]) or any(
        "endpoint" not in entry for entry in result["ndes"]
    ):
        raise AssertionError(f"{path}: an endpoint belongs to an NDES profile only")


def check_profiles_apply_semantics(document: dict[str, object], path: Path) -> None:
    """A job per change once applied, none under --check; changed is whether any change."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done apply says what it did")
        return
    assert isinstance(result, dict)
    if result["changed"] != bool(result["changes"]):
        raise AssertionError(f"{path}: changed is whether any profile changed")
    expected = 0 if result["check"] else len(result["changes"])
    if len(result["jobs"]) != expected:
        raise AssertionError(f"{path}: one job per change, and none under --check")


def check_export_semantics(document: dict[str, object], path: Path) -> None:
    """Each path once, written or skipped; every cluster path below a cluster exported."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done export says what it wrote")
        return
    assert isinstance(result, dict)
    files = list(result["files"])
    skipped = [entry["path"] for entry in result["skipped"]]
    if len(set(files + skipped)) != len(files) + len(skipped):
        raise AssertionError(f"{path}: a path is written or skipped, once")
    for name in ("accounts.yaml", "settings.yaml", "profiles.yaml", "path-lists.yaml"):
        if name not in files:
            raise AssertionError(f"{path}: an export always holds {name}")
    clusters = set(result["clusters"])
    for listed in files + skipped:
        parts = listed.split("/")
        if parts[0] == "clusters" and (len(parts) < 3 or parts[1] not in clusters):
            raise AssertionError(f"{path}: {listed} is below no cluster exported")
    for cluster in clusters:
        if f"clusters/{cluster}/cluster-settings.yaml" not in files:
            raise AssertionError(f"{path}: every cluster exported has its settings")


def check_history_reset_semantics(document: dict[str, object], path: Path) -> None:
    """A done reset published version 1; a partial is the one that did not."""

    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: a reset that ran says what it kept")
        return
    assert isinstance(result, dict)
    if result["published"] != (document["outcome"] == "done"):
        raise AssertionError(f"{path}: done exactly when version 1 was published")


def check_changes_publish_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    # Even a no-op publish reinstalls the release from the committed tree. The
    # helper therefore always tells the operator to reconcile nodes; a previous
    # failed deploy must not become invisible merely because the saved changes
    # were byte-identical on the retry.
    if not result["deployment_required"] or result["next_command"] is None:
        raise AssertionError(f"{path}: a publish must require explicit deploy")
    if result["changed"] and result["published_at"] is None:
        raise AssertionError(f"{path}: a changed publish requires a timestamp")
    # An object cannot be both written and removed by one version. The two
    # lists are what the audit record and the job page read, and a name in both
    # would describe a publish that did not happen.
    overlap = sorted(set(result["objects"]) & set(result["removed"]))
    if overlap:
        raise AssertionError(f"{path}: {', '.join(overlap)} is both published and removed")
    if result["changed"] and not (
        result["objects"]
        or result["removed"]
        or result["network"]
        or result["settings"]
        or result.get("regenerate")
        or result.get("handwritten")
    ):
        raise AssertionError(f"{path}: a changed publish names what it changed")


def check_reconcile_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    outcome = document["outcome"]
    if outcome == "done" and not result["converged"]:
        raise AssertionError(f"{path}: done reconcile must be converged")
    if outcome == "partial" and result["converged"]:
        raise AssertionError(f"{path}: partial reconcile cannot be converged")
    for node in result["nodes"]:
        node_outcome = node["outcome"]
        if node_outcome in ("current", "updated") and not node["verified"]:
            raise AssertionError(f"{path}: current/updated node must be verified")
        if node["current_before"] is True and (
            node["action"] != "skip" or node_outcome != "current"
        ):
            raise AssertionError(f"{path}: already-current node must be skipped")
        if node["action"] == "deploy" and node_outcome not in ("updated", "failed"):
            raise AssertionError(f"{path}: deploy action has an impossible node outcome")
        if node["action"] == "none" and node_outcome not in ("unavailable", "not_attempted"):
            raise AssertionError(f"{path}: no-action node has an impossible outcome")
    if result["converged"] and any(
        not node["verified"] or node["outcome"] not in ("current", "updated")
        for node in result["nodes"]
    ):
        raise AssertionError(f"{path}: converged requires every node verified current")


def check_cert_publish_semantics(document: dict[str, object], path: Path) -> None:
    """Publishing is what every certificate operation ends with, so this is shared.

    The invariant the phase gate names in its own words - "exactly the targets
    chosen, and no others" - cannot be measured from an envelope, because the
    envelope does not carry the registry. What can be measured is that the
    report does not contradict itself, and that a failure is never dressed up as
    a run that worked.
    """

    result = document["result"]
    if result is None:
        return
    certificates = result["certificates"]
    named = [entry["id"] for entry in certificates]
    if len(named) != len(set(named)):
        raise AssertionError(f"{path}: a certificate is reported twice")

    for entry in certificates:
        if entry["status"] in ("skipped", "failed") and entry["error"] is None:
            raise AssertionError(f"{path}: {entry['id']} is {entry['status']} without a reason")
        if entry["status"] in ("published", "unchanged") and entry["error"] is not None:
            raise AssertionError(f"{path}: {entry['id']} both succeeded and carries an error")
        # Nothing published means nothing to have changed on a target.
        if entry["status"] == "unchanged" and any(t["changed"] for t in entry["targets"]):
            raise AssertionError(f"{path}: {entry['id']} is unchanged but a target changed")

    # A cluster is only listed as changed if some certificate changed on it.
    changed_targets = {
        target["name"]
        for entry in certificates
        for target in entry["targets"]
        if target["changed"] and target["kind"] == "cluster"
    }
    for cluster in result["changed_clusters"]:
        if cluster not in changed_targets:
            raise AssertionError(f"{path}: {cluster} is listed as changed by nothing")

    # A rollout that failed cannot be reported by a done envelope.
    if document["outcome"] == "done":
        if any(entry["status"] == "failed" for entry in certificates):
            raise AssertionError(f"{path}: done envelope carries a failed certificate")
        if any(item["exit_code"] != 0 for item in result["deployments"]):
            raise AssertionError(f"{path}: done envelope carries a failed deployment")


def check_blocklist_apply_semantics(document: dict[str, object], path: Path) -> None:
    """A done apply names the list and its revision; a refusal names nothing it applied."""

    result = document["result"]
    if document["outcome"] == "done" and not isinstance(result, dict):
        raise AssertionError(f"{path}: a done blocklist_apply carries a result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a blocklist_apply that was not done carries no result")
    if document["outcome"] == "blocked":
        error = document["error"]
        if not isinstance(error, dict) or error.get("code") != "binding_mismatch":
            raise AssertionError(f"{path}: a blocked blocklist_apply is a binding mismatch")


def check_path_list_apply_semantics(document: dict[str, object], path: Path) -> None:
    """A done apply names the list and says either how many paths it wrote or whether it removed one."""

    result = document["result"]
    if document["outcome"] != "done":
        if result is not None:
            raise AssertionError(f"{path}: a path_list_apply that was not done carries no result")
        return
    if not isinstance(result, dict):
        raise AssertionError(f"{path}: a done path_list_apply carries a result")
    if ("paths" in result) == ("removed" in result):
        raise AssertionError(
            f"{path}: a done path_list_apply wrote paths or removed a list, not both"
        )


def check_vpatch_apply_semantics(document: dict[str, object], path: Path) -> None:
    """A done apply says the settings it wrote, or that a held version was accepted; never both."""

    result = document["result"]
    if document["outcome"] != "done":
        if result is not None:
            raise AssertionError(f"{path}: a vpatch_apply that was not done carries no result")
        return
    if not isinstance(result, dict):
        raise AssertionError(f"{path}: a done vpatch_apply carries a result")
    settings = {"enabled", "every_hours", "sources"}
    if result.keys() & {*settings, "accepted"} not in (settings, {"accepted"}):
        raise AssertionError(f"{path}: a done vpatch_apply is the settings whole, or an accept")
    if "sources" in result:
        check_vpatch_sources(result, path)


def check_vpatch_sources(result: dict[str, object], path: Path) -> None:
    """Each source once, and the interval beside them the first one's."""

    sources = result["sources"]
    names = [source["source"] for source in sources]
    if len(set(names)) != len(names):
        raise AssertionError(f"{path}: a source is listed once")
    if result["every_hours"] != sources[0]["every_hours"]:
        raise AssertionError(f"{path}: every_hours is the first source's")


def check_vpatch_state_semantics(document: dict[str, object], path: Path) -> None:
    """The counts, the times and the listed patches are of one version."""

    result = document["result"]
    if (document["outcome"] == "done") != isinstance(result, dict):
        raise AssertionError(f"{path}: a vpatch_state carries a result exactly when it is done")
    if not isinstance(result, dict):
        return
    check_vpatch_sources(result, path)
    for source in result["sources"]:
        check_vpatch_source(source, path)
    first = result["sources"][0]
    told = ("attempted_at", "fetched_at", "failed_at", "failure", "error", "held")
    if any(result[name] != first[name] for name in told):
        raise AssertionError(f"{path}: what is said beside the sources is the first one's")
    if (result["taken_at"] is None) != (result["patches"] == 0):
        raise AssertionError(f"{path}: patches are counted exactly when a version was taken")
    listed = result["listed"]
    if listed is not None:
        names = [patch["name"] for patch in listed]
        if len(set(names)) != len(names) or len(names) != result["patches"]:
            raise AssertionError(f"{path}: every patch in force is listed once")


def check_vpatch_source(source: dict[str, object], path: Path) -> None:
    failed = source["failed_at"] is not None
    if failed != bool(source["failure"]) or failed != bool(source["error"]):
        raise AssertionError(f"{path}: a failure is a time, a kind and a reason, or none of them")
    # Not `taken_at`: a held version is taken when it is accepted, between two attempts.
    for name in ("fetched_at", "failed_at"):
        if source[name] is not None and (
            source["attempted_at"] is None
            or datetime.fromisoformat(source[name]) > datetime.fromisoformat(source["attempted_at"])
        ):
            raise AssertionError(f"{path}: {name} is after the last attempt")
    if (source["taken_at"] is None) != (source["patches"] == 0):
        raise AssertionError(f"{path}: patches are counted exactly when a version was taken")
    held = source["held"]
    if held is not None and held["patches"] * 2 >= source["patches"]:
        raise AssertionError(f"{path}: a version is held for having less than half the patches")


def check_version_compare_semantics(document: dict[str, object], path: Path) -> None:
    """A result only when done, of two versions; only a proxy or a handwritten file has a name
    or comes and goes, and nothing was last touched after the newer of the two."""

    result = document["result"]
    if document["outcome"] == "done" and not isinstance(result, dict):
        raise AssertionError(f"{path}: a done version_compare carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} version_compare carries a result")
    if not isinstance(result, dict):
        return
    versions = (result["from"]["version"], result["to"]["version"])
    seen: set[tuple[str, str]] = set()
    for item in result["changes"]:
        if (item["kind"], item["name"]) in seen:
            raise AssertionError(f"{path}: {item['kind']} {item['name']} is listed twice")
        seen.add((item["kind"], item["name"]))
        own = item["kind"] in ("proxy", "handwritten")
        if own != bool(item["name"]) or (not own and item["change"] != "changed"):
            raise AssertionError(f"{path}: a {item['kind']} with the wrong name or change")
        if item["detail"] and item["kind"] != "rule_set":
            raise AssertionError(f"{path}: a {item['kind']} with a rule set's detail")
        if not min(versions) < item["version"] <= max(versions):
            raise AssertionError(f"{path}: a change last touched outside the two versions")
    if result["files"] and not result["changes"]:
        raise AssertionError(f"{path}: files differ and nothing is said to")


def check_blocklist_check_semantics(document: dict[str, object], path: Path) -> None:
    """A result only when done; a test says why exactly when it failed, and an
    address is excepted only on clusters its list goes to."""

    result = document["result"]
    if document["outcome"] == "done" and not isinstance(result, dict):
        raise AssertionError(f"{path}: a done blocklist_check carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} blocklist_check carries a result")
    if not isinstance(result, dict):
        return
    if result["kind"] == "list":
        failed = result["answer"] == "failed"
        if (result["problem"] is not None) != failed:
            raise AssertionError(f"{path}: a {result['answer']} test with the wrong problem")
        if failed and (result["entries"] or result["skipped"] or result["clusters"]):
            raise AssertionError(f"{path}: a failed test counts what it did not read")
        if result["clusters"] and not result["excepts"]:
            raise AssertionError(f"{path}: a test without exceptions counts what they took")
        return
    names = [item["name"] for item in result["lists"]]
    if len(set(names)) != len(names) or set(names) & set(result["unfetched"]):
        raise AssertionError(f"{path}: a list is named twice in an address check")
    for item in result["lists"]:
        if not set(item["excepted_on"]) <= set(item["clusters"]):
            raise AssertionError(
                f"{path}: {item['name']} is excepted on a cluster it does not go to"
            )


def check_dns_profile_apply_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done dns_profile_apply carries a result")
        return
    #
    # The result names what was applied and never what it contained: no
    # field values, no file path, no credentials. A key that is anything but
    # a key id, or a text that looks like a rendered INI line, did not come
    # from this helper.
    #
    for value in result.values():
        if isinstance(value, str) and (" = " in value or "\n" in value):
            raise AssertionError(f"{path}: dns_profile_apply result carries file content")


def check_cert_delete_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: only a failed cert_delete may carry no result")
        return
    assert isinstance(result, dict)
    certificates = result["certificates"]
    assert isinstance(certificates, list)
    by_state: dict[str, list[str]] = {"removed": [], "refused": [], "incomplete": []}
    for entry in certificates:
        assert isinstance(entry, dict)
        by_state[str(entry["state"])].append(str(entry["certificate"]))
        #
        # A refused certificate was not touched, so it has no layers to
        # report; a removed one has every layer gone and every node copy gone.
        #
        if entry["state"] == "refused" and (entry.get("layers") or entry.get("nodes")):
            raise AssertionError(f"{path}: a refused certificate carries layers")
        if entry["state"] == "removed":
            layers = entry.get("layers") or []
            nodes = entry.get("nodes") or []
            if any(layer["state"] not in ("removed", "absent") for layer in layers) or any(
                node["state"] not in ("removed", "absent") for node in nodes
            ):
                raise AssertionError(f"{path}: a removed certificate carries a kept layer")
    for state, ids in by_state.items():
        if result[state] != ids:
            raise AssertionError(f"{path}: result.{state} disagrees with the rows")
    #
    # The envelope follows the rows: done only when every row is removed,
    # blocked only when every row is refused.
    #
    if document["outcome"] == "done" and (by_state["refused"] or by_state["incomplete"]):
        raise AssertionError(f"{path}: done envelope carries a refused or incomplete row")
    if document["outcome"] == "blocked" and (by_state["removed"] or by_state["incomplete"]):
        raise AssertionError(f"{path}: blocked envelope carries a touched row")


def check_cert_issue_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        # A run that did not issue anything has nothing to report, and one
        # that says "done" with nothing to show for it did not come from this
        # engine. certbot's failure keeps its evidence under `diagnostics`,
        # never as a message cut off at the envelope's cap.
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done cert_issue carries a result")
        error = document["error"]
        assert isinstance(error, dict)
        if error["code"] == "certbot_failed":
            details = error["details"]
            if not isinstance(details, dict) or not details.get("diagnostics"):
                raise AssertionError(f"{path}: certbot_failed carries certbot's output")
        return
    if not result["targets"]["clusters"] and not result["targets"]["receivers"]:
        raise AssertionError(f"{path}: an issued certificate goes somewhere")
    # A wildcard cannot be proved over HTTP-01; certbot refuses it and so does
    # the form, so an envelope claiming otherwise did not come from this engine.
    if any(name.startswith("*.") for name in result["domains"]) and result["method"] != "dns-01":
        raise AssertionError(f"{path}: a wildcard needs DNS-01")
    if result["certbot_seconds"] > result["total_seconds"]:
        raise AssertionError(f"{path}: certbot cannot take longer than the whole run")
    # The publish half is the same report, held to the same rules.
    check_cert_publish_semantics(
        {"outcome": document["outcome"], "result": result["publish"]}, path
    )


def check_cert_import_semantics(document: dict[str, object], path: Path) -> None:
    """An import is a leaf's facts and the publish that followed; held to the same rules."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done cert_import carries a result")
        return
    if not result["publish"]["certificates"]:
        raise AssertionError(f"{path}: an import publishes the certificate it wrote")
    for entry in result["publish"]["certificates"]:
        if entry["id"] != result["certificate"]:
            raise AssertionError(f"{path}: an import publishes exactly the certificate it wrote")
    if result["not_after"] <= result["not_before"]:
        raise AssertionError(f"{path}: a certificate expires after it starts")
    check_cert_publish_semantics(
        {"outcome": document["outcome"], "result": result["publish"]}, path
    )


def check_cert_request_semantics(document: dict[str, object], path: Path) -> None:
    """A request is a CSR for the names it asked for; the CN is never a wildcard."""

    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done cert_request carries a result")
        return
    assert isinstance(result, dict)
    if str(result["domains"][0]).startswith("*."):
        raise AssertionError(f"{path}: the primary name cannot be a wildcard")
    if "PRIVATE KEY" in str(result["csr_pem"]):
        raise AssertionError(f"{path}: a request never carries the key")


def check_cert_target_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done cert_target carries a result")
        return
    assert isinstance(result, dict)
    certificates = result["certificates"]
    assert isinstance(certificates, list)
    by_state: dict[str, list[str]] = {
        "changed": [],
        "unchanged": [],
        "refused": [],
        "incomplete": [],
    }
    for entry in certificates:
        assert isinstance(entry, dict)
        by_state[str(entry["state"])].append(str(entry["certificate"]))
        added, abandoned = set(entry["added"]), set(entry["abandoned"])
        # One delta per request: a row gained targets or lost them, never both,
        # and a row that changed names what moved.
        if added and abandoned:
            raise AssertionError(f"{path}: a row both added and abandoned targets")
        if result["action"] == "add" and abandoned:
            raise AssertionError(f"{path}: an add abandoned a target")
        if result["action"] == "remove" and added:
            raise AssertionError(f"{path}: a remove added a target")
        if entry["state"] == "changed" and not (added or abandoned):
            raise AssertionError(f"{path}: a changed row names no target")
        # A refused or unchanged certificate was not touched.
        if entry["state"] in ("refused", "unchanged") and (
            added or abandoned or entry.get("layers") or entry.get("nodes")
        ):
            raise AssertionError(f"{path}: an untouched row carries a change")
        if entry["state"] == "changed" and (
            any(layer["state"] == "failed" for layer in entry.get("layers") or [])
            or any(node["state"] not in ("removed", "absent") for node in entry.get("nodes") or [])
        ):
            raise AssertionError(f"{path}: a changed row carries a kept copy")
    for state, ids in by_state.items():
        if result[state] != ids:
            raise AssertionError(f"{path}: result.{state} disagrees with the rows")
    deployments = result["deployments"]
    assert isinstance(deployments, list)
    if result["action"] == "remove" and deployments:
        raise AssertionError(f"{path}: a remove rolls nothing out")
    failed_deploys = [d for d in deployments if d["exit_code"] != 0]
    if document["outcome"] == "done" and (
        by_state["refused"] or by_state["incomplete"] or failed_deploys
    ):
        raise AssertionError(f"{path}: done envelope carries a refused or incomplete row")
    if document["outcome"] == "blocked" and (by_state["changed"] or by_state["incomplete"]):
        raise AssertionError(f"{path}: blocked envelope carries a touched row")


def check_cert_scep_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] in {"done", "partial"}:
            raise AssertionError(f"{path}: a done or pending cert_scep carries a result")
        return
    assert isinstance(result, dict)
    # An abandoned request is the end of it: done, with nothing to publish (B388).
    if result["state"] == "abandoned":
        if document["outcome"] != "done":
            raise AssertionError(f"{path}: an abandoned request is done")
        return
    # The wildcard is a SAN beside its base name; the CN is never a wildcard
    # (the engine refuses the request before Certmonger starts).
    if str(result["domains"][0]).startswith("*."):
        raise AssertionError(f"{path}: the primary name cannot be a wildcard")
    if result["state"] == "pending":
        if document["outcome"] != "partial" or "publication" in result:
            raise AssertionError(f"{path}: a pending request is partial and unpublished")
        return
    if document["outcome"] == "partial":
        raise AssertionError(f"{path}: an issued certificate is not partial")
    publication = result["publication"]
    assert isinstance(publication, dict)
    if publication["certificate"] != result["id"]:
        raise AssertionError(f"{path}: the publication names the enrolled certificate")
    if set(publication["sans"]) != set(result["domains"]):
        raise AssertionError(f"{path}: the issued SANs are exactly the requested names")
    check_cert_publish_semantics(
        {**document, "operation": "cert_publish", "result": publication["publish"]}, path
    )


def check_cluster_list_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        return
    assert isinstance(result, dict)
    ids = [entry["id"] for entry in result["clusters"]]
    # An ID is what every other row is keyed by; two of one would merge two
    # clusters on every page.
    if len(set(ids)) != len(ids):
        raise AssertionError(f"{path}: a cluster list names one cluster twice")


def check_cluster_node_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done cluster_node carries no result")
        return
    assert isinstance(result, dict)
    # An addition and a host change are proven by the host key the node
    # answered with; a removal asks the node nothing it could prove.
    if result["action"] != "removed" and result["host_key_fingerprint"] is None:
        raise AssertionError(f"{path}: an added, moved or rekeyed node names no host key")
    if (result["action"] == "host_changed") != ("previous_host" in result):
        raise AssertionError(f"{path}: previous_host belongs to a host change, and only to one")
    if result["action"] == "removed" and result["host_key_fingerprint"] is not None:
        raise AssertionError(f"{path}: a removed node carries a host key")
    #
    # What the helper always does (B598): a change of the node list rewrites
    # clusters.yaml, a change of the node's keys leaves the list alone, and
    # `keys_updated` may list none (a block that repeats the keys held) or some.
    # `files` is otherwise the helper's to fill.
    #
    files = result["files"]
    if (result["action"] in ("added", "removed", "host_changed")) != ("clusters.yaml" in files):
        raise AssertionError(
            f"{path}: clusters.yaml is listed for a node list change, and only then"
        )


def check_cluster_define_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done cluster_define carries no result")
        return
    assert isinstance(result, dict)
    # A creation is proven by every node answering with its own host key; a
    # removal asks no node anything, and is kept in the archive it names.
    if result["action"] == "added":
        if len(result["host_key_fingerprints"]) != len(result["nodes"]):
            raise AssertionError(f"{path}: a created cluster names a host key per node")
        if result["archive"] is not None:
            raise AssertionError(f"{path}: a created cluster names an archive")
    else:
        if result["host_key_fingerprints"]:
            raise AssertionError(f"{path}: a removed cluster carries host keys")
        if not result["archive"]:
            raise AssertionError(f"{path}: a removed cluster names no archive")


def check_cert_receiver_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: a {document['outcome']} cert_receiver carries a result")
        return
    assert isinstance(result, dict)
    layers = result["layers"]
    assert isinstance(layers, list)
    failed = [layer for layer in layers if isinstance(layer, dict) and layer["state"] == "failed"]
    # A layer that failed is what `partial` means; `done` has none.
    if document["outcome"] == "done" and failed:
        raise AssertionError(f"{path}: a done cert_receiver has a failed layer")
    if document["outcome"] == "partial" and not failed:
        raise AssertionError(f"{path}: a partial cert_receiver names no failed layer")
    # A removal leaves nothing to instruct; a registration always does.
    if result["action"] == "removed" and result["instructions"]:
        raise AssertionError(f"{path}: a removal carries instructions")
    if result["action"] == "added" and not result["instructions"]:
        raise AssertionError(f"{path}: a registration carries no instructions")


def check_ui_tls_install_semantics(document: dict[str, object], path: Path) -> None:
    # One certificate, installed or already served; anything else is a refusal
    # and names no certificate as installed.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done ui_tls_install carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} ui_tls_install carries a result")


def check_probe_semantics(document: dict[str, object], path: Path) -> None:
    # `done` is a probe some node ran - it answered, and it holds the source
    # address or none was asked for; `failed` with a result is one no node
    # could run. Each warning is a node that answered and refused.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done probe carries no result")
    if not isinstance(result, dict):
        return
    nodes = result["nodes"]
    assert isinstance(nodes, list)
    ran = [node for node in nodes if node["reachable"] and node["source_held"] is not False]
    if document["outcome"] == "done" and not ran:
        raise AssertionError(f"{path}: a done probe that no node ran")
    if document["outcome"] == "failed" and ran:
        raise AssertionError(f"{path}: a failed probe that a node ran")
    refused = {node["node"] for node in nodes if node["reachable"] and node["error"]}
    warned = {warning["node"] for warning in document["warnings"]}  # type: ignore[union-attr]
    if warned != refused:
        raise AssertionError(f"{path}: warnings name {sorted(warned)}, refusals {sorted(refused)}")


def check_resolve_semantics(document: dict[str, object], path: Path) -> None:
    # Each name has an address or a reason it has none, never both: the web
    # writes the address into a preview, or says the sentence.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done resolve carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} resolve carries a result")
    if isinstance(result, dict):
        names = result["names"]
        assert isinstance(names, list)
        for entry in names:
            if (entry["address"] is None) == (entry["problem"] is None):
                raise AssertionError(f"{path}: {entry['name']} needs an address or a problem")


def check_receiver_fetches_semantics(document: dict[str, object], path: Path) -> None:
    # Each receiver once, sorted by ID; a fetch is never later than the reading
    # and never before the moment it was asked from. A witness is unread at most
    # once.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done receiver_fetches carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} receiver_fetches carries a result")
    if isinstance(result, dict):
        receivers = result["receivers"]
        assert isinstance(receivers, list)
        names = [entry["id"] for entry in receivers]
        if names != sorted(set(names)):
            raise AssertionError(f"{path}: receivers are listed once each, by ID")
        for entry in receivers:
            if entry["fetched_at"] is not None and entry["fetched_at"] < result["since"]:
                raise AssertionError(f"{path}: {entry['id']} fetched before the reading's since")
        sources = [entry["source"] for entry in result["unread"]]
        if len(set(sources)) != len(sources):
            raise AssertionError(f"{path}: a witness is unread once")


def check_http01_check_semantics(document: dict[str, object], path: Path) -> None:
    # A result only on success, and each answer with what it says and nothing
    # else: an address unless the name did not resolve, a status only from the
    # other service, a problem from a silence or a redirect that led nowhere.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done http01_check carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} http01_check carries a result")
    if not isinstance(result, dict):
        return
    #
    # One answer per name, each name once (pass Ä). An unresolved name has a
    # problem only when its lookup failed or did not finish in time.
    #
    names = [checked["name"] for checked in result["checks"]]
    if len(names) != len(set(names)):
        raise AssertionError(f"{path}: a name answered twice")
    for checked in result["checks"]:
        answer = checked["answer"]
        shape = (checked["address"] is not None, checked["status"] is not None)
        expected = {
            "reached": (True, False),
            "other": (True, True),
            "silent": (True, False),
            "unresolved": (False, False),
        }[answer]
        if shape != expected:
            raise AssertionError(f"{path}: a {answer} answer with the wrong address or status")
        if answer == "reached" and checked["problem"] is not None:
            raise AssertionError(f"{path}: a reached answer with a problem")
        if answer == "silent" and checked["problem"] is None:
            raise AssertionError(f"{path}: a silent answer without its problem")


def check_list_files_semantics(document: dict[str, object], path: Path) -> None:
    # A result only on success; each file once, by name. A revision of 0 is a
    # file that cannot be read and has no digest, and only an unread path list
    # carries its content: a list the poller already knows does not.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done list_files carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} list_files carries a result")
    if isinstance(result, dict):
        for kind in ("path_lists", "blocklists"):
            files = result[kind]
            assert isinstance(files, list)
            names = [entry["name"] for entry in files]
            if names != sorted(set(names)):
                raise AssertionError(f"{path}: {kind} are listed once each, by name")
            for entry in files:
                if (entry["revision"] == 0) != (entry["digest"] == ""):
                    raise AssertionError(
                        f"{path}: {entry['name']} has a revision 0 only with no digest"
                    )
                if ("paths" in entry) != ("description" in entry):
                    raise AssertionError(
                        f"{path}: {entry['name']} carries its description and paths together"
                    )
                if entry["revision"] == 0 and "paths" in entry:
                    raise AssertionError(f"{path}: {entry['name']} cannot be read yet has content")


def check_lists_list_semantics(document: dict[str, object], path: Path) -> None:
    # A result only on success; each list once, by name; a file without a row
    # is the one status that comes with `stored` false, and no row says it.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done {document['operation']} carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(
            f"{path}: a {document['outcome']} {document['operation']} has a result"
        )
    if isinstance(result, dict):
        (entries,) = result.values()
        assert isinstance(entries, list)
        names = [entry["name"] for entry in entries]
        if names != sorted(set(names)):
            raise AssertionError(f"{path}: lists are listed once each, by name")
        for entry in entries:
            if (entry["status"] == "Only on the manager") == entry["stored"]:
                raise AssertionError(
                    f"{path}: {entry['name']} is only on the manager exactly when it is not stored"
                )


def check_blocklist_states_semantics(document: dict[str, object], path: Path) -> None:
    # A result only on success; each list once, by name. A failure or a fetch is
    # one of the attempts, so neither is later than the last attempt, and a list
    # never fetched keeps no entries.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done blocklist_states carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} blocklist_states carries a result")
    if isinstance(result, dict):
        lists = result["lists"]
        assert isinstance(lists, list)
        names = [entry["name"] for entry in lists]
        if names != sorted(set(names)):
            raise AssertionError(f"{path}: lists are listed once each, by name")
        for entry in lists:
            attempted = entry["attempted_at"]
            for field in ("fetched_at", "failed_at"):
                if entry[field] is not None and (attempted is None or entry[field] > attempted):
                    raise AssertionError(
                        f"{path}: {entry['name']}'s {field} is after its last attempt"
                    )
            if entry["fetched_at"] is None and entry["entries"]:
                raise AssertionError(f"{path}: {entry['name']} was never fetched but keeps entries")


def check_ndes_server_semantics(document: dict[str, object], path: Path) -> None:
    # A result only on success; the CA that issues the server's RA certificate
    # is the first shown, since it is the one the server enrolls for.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done ndes_server carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} ndes_server carries a result")
    if isinstance(result, dict) and "authorities" in result:
        authorities = result["authorities"]
        assert isinstance(authorities, list)
        if any(a["issues_ra"] for a in authorities) and not authorities[0]["issues_ra"]:
            raise AssertionError(f"{path}: the CA that issues for NDES is not shown first")


def check_cert_export_semantics(document: dict[str, object], path: Path) -> None:
    # A file only on success, and named and typed after its form: the web
    # serves it under that name and type, so a key must not leave as a .pfx.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done cert_export carries no file")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} cert_export carries a file")
    if isinstance(result, dict):
        key = result["format"] == "pem-key"
        suffix = ".key.pem" if key else ".pfx"
        media = "application/x-pem-file" if key else "application/x-pkcs12"
        if result["filename"] != f"{result['id']}{suffix}" or result["media_type"] != media:
            raise AssertionError(f"{path}: the file is not named and typed after its format")


def check_bmc_semantics(document: dict[str, object], path: Path) -> None:
    # An answer or a refusal, never both: a refused save wrote nothing.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done bmc carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} bmc carries a result")


def check_bmc_install_semantics(document: dict[str, object], path: Path) -> None:
    # Done only with the attempt that installed it; a failure is the error alone,
    # so a job page cannot show an attempt beside a refusal.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done bmc_install carries no attempt")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} bmc_install carries an attempt")


def check_oidc_semantics(document: dict[str, object], path: Path) -> None:
    # An answer or a refusal, never both; and Verify's verdict is its checks',
    # so a page reading `ok` cannot show green over a failed check.
    result = document["result"]
    if document["outcome"] == "done" and result is None:
        raise AssertionError(f"{path}: a done oidc carries no result")
    if document["outcome"] != "done" and result is not None:
        raise AssertionError(f"{path}: a {document['outcome']} oidc carries a result")
    if isinstance(result, dict) and "checks" in result:
        checks = result["checks"]
        assert isinstance(checks, list)
        if result["ok"] != all(check["ok"] for check in checks):
            raise AssertionError(f"{path}: verify's ok disagrees with its checks")


def check_backup_run_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: a {document['outcome']} backup_run carries a result")
        return
    assert isinstance(result, dict)
    nodes = result["nodes"]
    assert isinstance(nodes, list)
    names = [node["name"] for node in nodes]
    if len(set(names)) != len(names):
        raise AssertionError(f"{path}: backup_run node names must be unique")
    failed = [node for node in nodes if node["outcome"] == "failed"]
    done = [node for node in nodes if node["outcome"] == "done"]
    # The outcome is derived from the nodes: all done, none done, or some.
    expected = "done" if not failed else ("partial" if done else "failed")
    if document["outcome"] != expected:
        raise AssertionError(f"{path}: backup_run outcome does not follow its nodes")
    for node in nodes:
        if node["outcome"] == "done":
            if node["version"] != result["version"] or node["size_bytes"] is None or node["error"]:
                raise AssertionError(f"{path}: a done node carries the run version and a size")
        elif node["version"] is not None or node["size_bytes"] is not None or not node["error"]:
            raise AssertionError(f"{path}: a failed node carries only a reason")
    # A partial run names every failed node in its warnings, so the job row can say which.
    warned = {warning.get("node") for warning in document["warnings"]}
    if {node["name"] for node in failed} != warned:
        raise AssertionError(f"{path}: backup_run warnings do not match the failed nodes")


def check_backup_schedule_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: only a failed backup_schedule may carry no result")
        return
    assert isinstance(result, dict)
    schedule = result["schedule"]
    assert isinstance(schedule, dict)
    if result["cluster"] != document["cluster"]:
        raise AssertionError(f"{path}: backup_schedule result names another cluster")
    if schedule["unit"] != f"haprion-state-backup@{result['cluster']}.timer":
        raise AssertionError(f"{path}: backup_schedule unit is not the cluster's timer instance")
    # `done` is the read-back: systemd knows the timer, reports the requested
    # calendar and sits in the requested enabled/active state.
    if schedule["known"] is not True:
        raise AssertionError(f"{path}: a done backup_schedule names a timer systemd loaded")
    expected = backup_schedule.parse_schedule(result).calendar()
    if schedule["calendar"] != expected:
        raise AssertionError(f"{path}: backup_schedule calendar does not match the request")
    if schedule.get("retention") != result["retention"]:
        raise AssertionError(f"{path}: backup_schedule read-back keeps another retention")
    if schedule["enabled"] is not result["enabled"] or schedule["active"] is not result["enabled"]:
        raise AssertionError(f"{path}: backup_schedule timer state does not match the request")


def check_node_restore_prepare_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done node_restore_prepare carries its run")
        return
    assert isinstance(result, dict)
    if result["cluster"] != document["cluster"]:
        raise AssertionError(f"{path}: node_restore_prepare result names another cluster")
    # Test mode is exactly the mode with a profile: the rewrite has values or does not happen.
    if (result["mode"] == "test") != (result["profile"] is not None):
        raise AssertionError(f"{path}: node_restore_prepare mode and profile disagree")
    # The pasted line authorizes this run's key, restricted and for a while only (B182).
    paste = str(result["paste"])
    if f"haprion-restore-{result['run']}" not in paste or ",restrict," not in paste:
        raise AssertionError(f"{path}: the pasted line is not this run's restricted key")
    if 'expiry-time="' not in paste:
        raise AssertionError(f"{path}: the pasted line lets the target accept the key forever")


def check_node_restore_preview_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done node_restore_preview carries its plan")
        return
    assert isinstance(result, dict)
    problems = result["problems"]
    assert isinstance(problems, list)
    # done means run may proceed; a plan that stops carries why.
    if document["outcome"] == "done" and problems:
        raise AssertionError(f"{path}: a done preview lists problems")
    if document["outcome"] == "blocked" and not problems:
        raise AssertionError(f"{path}: a blocked preview with a plan names no problem")
    plan = result["plan"]
    assert isinstance(plan, dict)
    if (plan["mode"] == "test") != (plan["keepalived"] == "mask"):
        raise AssertionError(f"{path}: keepalived is masked in test mode and only there")
    # B183: what an overwrite changes, and the backup and pair it read, belong
    # to an overwrite and to nothing else.
    overwrite = plan["mode"] == "overwrite"
    compared = {"changed", "unchanged", "quarantined", "network_unchanged"}
    if overwrite != ("overwrite" in result) or any(overwrite != (key in plan) for key in compared):
        raise AssertionError(f"{path}: only an overwrite's preview says what it changes")


def check_node_restore_discard_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done node_restore_discard names its run")
        return
    assert isinstance(result, dict)
    if document["outcome"] != "done":
        raise AssertionError(f"{path}: only a done node_restore_discard carries a result")


def check_node_restore_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done node_restore carries its result")
        return
    assert isinstance(result, dict)
    sessions = result["sessions"]
    assert isinstance(sessions, dict)
    if document["outcome"] == "done":
        # B176: rolled back is a kind of failure, never a success.
        if result["rolled_back"] or "stage" in result or "finish" not in sessions:
            raise AssertionError(f"{path}: a done restore reached finish without rolling back")
        if not result.get("address") or not result.get("hostname"):
            raise AssertionError(f"{path}: a done restore names the node it made")
    elif "stage" not in result or result["stage"] not in sessions:
        raise AssertionError(f"{path}: a failed restore names the session it stopped in")


def check_node_restore_status_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] == "done":
            raise AssertionError(f"{path}: a done node_restore_status says how the run stands")
        return
    assert isinstance(result, dict)
    if document["outcome"] != "done":
        raise AssertionError(f"{path}: only a done node_restore_status carries a result")
    carried = {"outcome", "error", "result"}
    if result["state"] != "finished":
        if carried & set(result):
            raise AssertionError(f"{path}: only a finished run carries an outcome")
        return
    if not carried <= set(result):
        raise AssertionError(f"{path}: a finished run carries its outcome, error and result")
    if (result["outcome"] == "done") != (result["error"] is None):
        raise AssertionError(f"{path}: a finished run names an error exactly when it failed")
    # The run's own rules, as `node_restore` would have answered.
    check_node_restore_semantics({"outcome": result["outcome"], "result": result["result"]}, path)


def check_dynamic_unblock_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: only a failed dynamic_unblock may carry no result")
        return
    assert isinstance(result, dict)
    nodes = result["nodes"]
    taken = [node for node in nodes if node["outcome"] == "done"]
    missed = len(nodes) - len(taken)
    #
    # A node is done when every address left it, and the outcome is the count
    # of nodes: all is `done`, some is `partial`, none is `failed`; one warning
    # for each node that did not lift the block.
    #
    expected = "done" if not missed else "partial" if taken else "failed"
    if document["outcome"] != expected:
        raise AssertionError(
            f"{path}: {len(taken)} of {len(nodes)} nodes is {expected}, not {document['outcome']}"
        )
    warnings = document["warnings"]
    assert isinstance(warnings, list)
    if len(warnings) != missed:
        raise AssertionError(f"{path}: one warning per node that did not lift the block")
    for node in nodes:
        every = all(entry["outcome"] == "done" for entry in node["addresses"])
        if node["outcome"] == "done" and (not every or not node["addresses"]):
            raise AssertionError(f"{path}: a node is done only when every address left it")
        if (node["outcome"] == "done") != (node["message"] is None):
            raise AssertionError(f"{path}: a message says why a node did not, and only then")


def check_server_state_semantics(document: dict[str, object], path: Path) -> None:
    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: only a failed server_state may carry no result")
        return
    assert isinstance(result, dict)
    entries = [entry for node in result["nodes"] for entry in node["servers"]]
    taken = [entry for entry in entries if entry["outcome"] == "done"]
    missed = len(entries) - len(taken)
    #
    # The outcome is the count, and nothing else: every server on every node
    # is `done`, some is `partial`, none is `failed`. Each one missed is one
    # warning, so a reader of the job sees which node and which server.
    #
    expected = "done" if not missed else "partial" if taken else "failed"
    if document["outcome"] != expected:
        raise AssertionError(
            f"{path}: {len(taken)} of {len(entries)} taken is {expected}, not {document['outcome']}"
        )
    warnings = document["warnings"]
    assert isinstance(warnings, list)
    if len(warnings) != missed:
        raise AssertionError(f"{path}: one warning per server a node did not take")
    for entry in entries:
        if (entry["outcome"] == "done") != (entry["message"] is None):
            raise AssertionError(
                f"{path}: a message says why a server was not taken, and only then"
            )


def check_api_token_semantics(document: dict[str, object], path: Path) -> None:
    """A secret is shown once and begins with the prefix the list shows; a token is listed once."""

    result = document["result"]
    if result is None:
        if document["outcome"] != "failed":
            raise AssertionError(f"{path}: only a failed api_token may carry no result")
        return
    assert isinstance(result, dict)
    if document["outcome"] != "done":
        raise AssertionError(f"{path}: an api_token change is done or failed, never partial")
    if result["action"] == "add":
        if not str(result["secret"]).startswith(str(result["token"]["prefix"])):
            raise AssertionError(f"{path}: the prefix is the first characters of the secret")
    elif result["action"] == "list":
        names = [token["name"] for token in result["tokens"]]
        if len(set(names)) != len(names):
            raise AssertionError(f"{path}: a token is listed once")
        for token in result["tokens"]:
            if (token["state"] == "revoked") != (token["revoked_at"] is not None):
                raise AssertionError(f"{path}: a token is revoked exactly when it has a revoked_at")


SEMANTIC_CHECKS = {
    "status": check_status_semantics,
    "list": check_list_semantics,
    "cert_list": check_cert_list_semantics,
    "network": check_network_semantics,
    "list_backups": check_backup_semantics,
    "backup_run": check_backup_run_semantics,
    "backup_schedule": check_backup_schedule_semantics,
    "inventory": check_inventory_semantics,
    "objects": check_objects_semantics,
    "regeneration": check_regeneration_semantics,
    "handwritten": check_handwritten_semantics,
    "publish": check_publish_semantics,
    "revert": check_revert_semantics,
    "cluster_settings": check_cluster_settings_semantics,
    "changes_publish": check_changes_publish_semantics,
    "objects_apply": check_objects_apply_semantics,
    "network_apply": check_network_apply_semantics,
    "cluster_settings_apply": check_network_apply_semantics,
    "user_apply": check_user_apply_semantics,
    "settings_apply": check_settings_apply_semantics,
    "profiles_apply": check_profiles_apply_semantics,
    "blocklists_apply": check_profiles_apply_semantics,
    "path_lists_apply": check_profiles_apply_semantics,
    "user_list": check_user_list_semantics,
    "api_token": check_api_token_semantics,
    "user_action": check_user_action_semantics,
    "config_status": check_config_status_semantics,
    "cert_renew": check_cert_renew_semantics,
    "settings_show": check_settings_show_semantics,
    "profiles_list": check_profiles_list_semantics,
    "export": check_export_semantics,
    "reset_history": check_history_reset_semantics,
    "readings": check_readings_semantics,
    "deploy": check_reconcile_semantics,
    "cert_deploy": check_reconcile_semantics,
    "cert_issue": check_cert_issue_semantics,
    "cert_import": check_cert_import_semantics,
    "cert_request": check_cert_request_semantics,
    "dns_profile_apply": check_dns_profile_apply_semantics,
    "blocklist_apply": check_blocklist_apply_semantics,
    "path_list_apply": check_path_list_apply_semantics,
    "vpatch_apply": check_vpatch_apply_semantics,
    "vpatch_state": check_vpatch_state_semantics,
    "blocklist_check": check_blocklist_check_semantics,
    "version_compare": check_version_compare_semantics,
    "ndes_profile_apply": check_dns_profile_apply_semantics,
    "cert_publish": check_cert_publish_semantics,
    "cert_target": check_cert_target_semantics,
    "cert_delete": check_cert_delete_semantics,
    "cert_scep": check_cert_scep_semantics,
    "cert_receiver": check_cert_receiver_semantics,
    "cluster_node": check_cluster_node_semantics,
    "cluster_define": check_cluster_define_semantics,
    "server_state": check_server_state_semantics,
    "dynamic_unblock": check_dynamic_unblock_semantics,
    "dynamic_block": check_dynamic_unblock_semantics,
    "cluster_list": check_cluster_list_semantics,
    "ui_tls_install": check_ui_tls_install_semantics,
    "oidc": check_oidc_semantics,
    "resolve": check_resolve_semantics,
    "receiver_fetches": check_receiver_fetches_semantics,
    "blocklist_states": check_blocklist_states_semantics,
    "list_files": check_list_files_semantics,
    "path_lists_list": check_lists_list_semantics,
    "blocklists_list": check_lists_list_semantics,
    "ndes_server": check_ndes_server_semantics,
    "http01_check": check_http01_check_semantics,
    "probe": check_probe_semantics,
    "cert_export": check_cert_export_semantics,
    "bmc": check_bmc_semantics,
    "bmc_install": check_bmc_install_semantics,
    "node_restore_prepare": check_node_restore_prepare_semantics,
    "node_restore_preview": check_node_restore_preview_semantics,
    "node_restore": check_node_restore_semantics,
    "node_restore_discard": check_node_restore_discard_semantics,
    "node_restore_status": check_node_restore_status_semantics,
}


def make_semantically_invalid(document: dict[str, object]) -> dict[str, object]:
    invalid = deepcopy(document)
    operation = invalid["operation"]
    result = invalid["result"]

    if result is None:
        invalid["outcome"] = "done"
        return invalid

    assert isinstance(result, dict)

    if operation == "status":
        result["summary"]["configured_nodes"] += 1
    elif operation == "list":
        result["total_versions"] = 0
    elif operation == "cert_list" and "certificates" in result:
        result["certificates"].append(deepcopy(result["certificates"][0]))
    elif operation == "cert_list":
        entries = result["registry"]["certificates"]
        entries.append(deepcopy(entries[0]))
    elif operation == "network":
        result["default_vip"] = "not-a-vip-in-this-table"
    elif operation == "list_backups":
        result["nodes"][0]["latest_version"] = "2026-01-01_00-00-00"
    elif operation == "inventory":
        result["proxies"].append(deepcopy(result["proxies"][0]))
    elif operation == "objects":
        result["objects"][1]["readable"] = True
    elif operation == "regeneration":
        if result.get("unchanged"):
            result["outcome"] = "changed"
        elif result["outcome"] == "changed":
            result["diff"] = None
        else:
            result["outcome"] = "changed"
    elif operation == "handwritten":
        if result["state"] == "pending":
            result["diff"]["files"].append({**result["diff"]["files"][0], "path": "core/other.cfg"})
        elif result["state"] == "refused":
            result["message"] = ""
        else:
            result["fingerprint"] = "c" * 64
    elif operation == "readings":
        first = next(iter(result["reads"].values()))
        first["envelope"] = None
        first["exit_code"] = 0
    elif operation in (
        "user_apply",
        "settings_apply",
        "profiles_apply",
        "blocklists_apply",
        "path_lists_apply",
    ):
        result["changed"] = not result["changed"]
    elif operation == "user_list":
        result["accounts"].append(deepcopy(result["accounts"][0]))
    elif operation == "api_token":
        if result["action"] == "add":
            result["secret"] = "hap_" + "Z" * 43
        elif result["action"] == "list":
            result["tokens"].append(deepcopy(result["tokens"][0]))
        else:
            invalid["outcome"] = "partial"
    elif operation == "user_action":
        result["action"] = "add"
        result.pop("role", None)
    elif operation == "config_status":
        result["published"]["state"] = "unpublished"
        result["saved_is_published"] = True
    elif operation == "cert_renew":
        result["failed"] = ["ndes"]
    elif operation == "settings_show":
        result["oidc"]["verified"] = False
    elif operation == "profiles_list":
        result["dns"].append(deepcopy(result["dns"][0]))
    elif operation == "export":
        result["skipped"].append({"path": result["files"][0], "reason": "written twice"})
    elif operation == "reset_history":
        result["published"] = not result["published"]
    elif operation in ("network_apply", "cluster_settings_apply"):
        result["deployment_required"] = not result["deployment_required"]
    elif operation == "objects_apply":
        result["unchanged"].append(result["added"][0] if result["added"] else "shop")
        result["added"].append(result["unchanged"][-1])
    elif operation == "cluster_settings":
        if result.get("tls_profiles"):
            result["tls_profiles"].append(deepcopy(result["tls_profiles"][0]))
        elif result["log_targets"]:
            result["log_targets"].append(deepcopy(result["log_targets"][0]))
        else:
            result["metrics"] = {"port": 8405, "sources": ["192.0.2.0/24"]}
    elif operation in (
        "publish",
        "revert",
        "changes_publish",
    ):
        result["deployment_required"] = False
    elif operation in ("deploy", "cert_deploy"):
        result["converged"] = not result["converged"]
    elif operation == "cert_publish":
        result["changed_clusters"] = ["a-cluster-nothing-changed-on"]
    elif operation == "cert_issue":
        result["method"] = "http-01"
        result["domains"] = ["*." + str(result["id"])]
    elif operation == "cert_import":
        result["publish"]["certificates"][0]["id"] = "a-certificate-the-import-did-not-write"
    elif operation == "cert_request":
        result["domains"] = ["*." + str(result["domains"][0])]
    elif operation in {"dns_profile_apply", "ndes_profile_apply"}:
        result["plugin"] = "dns_example_login = leaked-example"
    elif operation == "blocklist_apply":
        invalid["outcome"] = "failed"
    elif operation == "path_list_apply":
        if "removed" in result:
            result["paths"] = 1
        else:
            result["removed"] = False
    elif operation == "vpatch_apply":
        if "accepted" in result:
            result["enabled"] = True
        else:
            result["accepted"] = True
    elif operation == "vpatch_state":
        if result["listed"]:
            result["listed"].append(dict(result["listed"][0]))
        elif result["held"] is not None:
            for said in (result, result["sources"][0]):
                said["held"] = {**said["held"], "patches": said["patches"]}
        elif result["failed_at"] is not None:
            for said in (result, result["sources"][0]):
                said["error"] = ""
        elif len(result["sources"]) > 1:
            result["sources"][1]["patches"] = 0
        else:
            result["patches"] = 1 if result["taken_at"] is None else 0
    elif operation == "version_compare":
        if result is None:
            invalid["outcome"] = "done"
        elif result["changes"]:
            result["changes"].append(dict(result["changes"][0]))
        else:
            invalid["outcome"] = "failed"
    elif operation == "blocklist_check":
        if result is None:
            invalid["outcome"] = "done"
        elif result["kind"] == "list":
            result["problem"] = None if result["answer"] == "failed" else "it was read"
        elif result["lists"]:
            result["lists"][0]["excepted_on"].append("a-cluster-the-list-does-not-go-to")
        else:
            invalid["outcome"] = "failed"
    elif operation == "cert_target":
        result["changed"] = ["a-certificate-no-row-names"]
    elif operation == "cert_delete":
        result["removed"] = ["a-certificate-no-row-names"]
    elif operation == "cert_scep":
        if result["state"] == "abandoned":
            invalid["outcome"] = "failed"
        else:
            result["domains"] = ["*." + str(result["domains"][0])]
    elif operation == "backup_run":
        result["nodes"][0]["outcome"] = "failed"
    elif operation == "backup_schedule":
        result["schedule"]["calendar"] = "*-*-* 00:00:00"
    elif operation == "cluster_list":
        result["clusters"] = result["clusters"] + [result["clusters"][0]]
    elif operation == "cluster_node":
        result["host_key_fingerprint"] = (
            "SHA256:" + "A" * 43 if result["action"] == "removed" else None
        )
    elif operation == "cluster_define":
        result["archive"] = "beta-20260930-101500" if result["action"] == "added" else None
    elif operation == "cert_receiver":
        result["layers"] = [{"layer": "account", "state": "failed", "detail": "userdel: busy"}]
    elif operation == "ui_tls_install":
        invalid["outcome"] = "failed"
    elif operation == "resolve":
        result["names"][0]["problem"] = "said beside an address"
    elif operation == "receiver_fetches":
        result["receivers"].append(dict(result["receivers"][0]))
    elif operation == "blocklist_states":
        result["lists"].append(dict(result["lists"][0]))
    elif operation in ("path_lists_list", "blocklists_list"):
        (entries,) = result.values()
        entries[0]["stored"] = entries[0]["status"] != "Only on the manager"
        entries.append(dict(entries[0]))
    elif operation == "list_files":
        once = {"name": "community", "revision": 1, "digest": "a1" * 32}
        result["blocklists"] = [once, dict(once)]
    elif operation == "ndes_server":
        if "authorities" in result:
            result["authorities"][0]["issues_ra"] = False
            result["authorities"].append({**result["authorities"][0], "issues_ra": True})
        else:
            invalid["outcome"] = "failed"
    elif operation == "http01_check":
        if result is None:
            invalid["outcome"] = "done"
        else:
            first = result["checks"][0]
            first["address"] = None if first["answer"] != "unresolved" else "192.0.2.80"
    elif operation == "probe":
        for node in result["nodes"]:
            node["reachable"] = invalid["outcome"] == "failed"
            node["source_held"] = None
            node["error"] = None
        invalid["warnings"] = []
    elif operation == "cert_export":
        if result is None:
            invalid["outcome"] = "done"
        else:
            result["filename"] = result["id"] + (
                ".pfx" if result["format"] == "pem-key" else ".key.pem"
            )
    elif operation == "bmc":
        invalid["outcome"] = "failed"
    elif operation == "bmc_install":
        if result is None:
            invalid["result"] = {"id": "bmc-01.example.net"}
        else:
            invalid["result"] = None
    elif operation == "oidc":
        if "checks" in result:
            result["ok"] = not result["ok"]
        else:
            invalid["outcome"] = "failed"
    elif operation == "server_state":
        first = result["nodes"][0]["servers"][0]
        first["outcome"] = "failed" if first["outcome"] == "done" else "done"
    elif operation in ("dynamic_unblock", "dynamic_block"):
        first = result["nodes"][0]
        first["outcome"] = "failed" if first["outcome"] == "done" else "done"
    elif operation == "node_restore_prepare":
        result["mode"] = "new_vm"
    elif operation == "node_restore_preview":
        result["problems"] = [] if result["problems"] else ["a problem the outcome ignores"]
    elif operation == "node_restore_discard":
        invalid["outcome"] = "blocked"
    elif operation == "node_restore_status":
        if result["state"] == "finished":
            result["outcome"] = "failed" if result["outcome"] == "done" else "done"
        else:
            result["state"] = "finished"
    elif operation == "node_restore":
        if invalid["outcome"] == "done":
            result["rolled_back"] = True
        else:
            result.pop("stage", None)
    else:
        raise AssertionError(f"no semantic mutation defined for {operation}")

    return invalid


class NotApplicable(Exception):
    """This mutation has nothing to change in this particular fixture.

    Raised rather than returning quietly, because a mutation that silently did
    nothing would be indistinguishable from one that is broken. The run tracks
    which mutations fired at least once and fails if any never did, so an
    optional block can have its own fixture without weakening the guarantee
    that every rule here is actually exercised.
    """


def claim_current_on_an_empty_receiver(document: dict[str, object]) -> None:
    """The lie the C5 listing must not be able to tell.

    `published_at` is the manager's own write and `current` compares it with the
    source. A target nothing was ever written to cannot be carrying the current
    certificate, and a document saying so did not come from this engine.
    """

    result = document["result"]
    assert isinstance(result, dict)
    for entry in result.get("registry", {}).get("certificates", ()):
        for receiver in entry["targets"]["receivers"]:
            receiver["published_at"] = None
            receiver["current"] = True
            return
    raise NotApplicable


def drop_the_shared_distribution_copy(document: dict[str, object]) -> None:
    """A certificate a cluster reads always has a shared copy to report on."""

    result = document["result"]
    assert isinstance(result, dict)
    for entry in result.get("registry", {}).get("certificates", ()):
        if entry["targets"]["clusters"]:
            entry["distribution"] = None
            return
    raise NotApplicable


def drop_a_created_node_key(document: dict[str, object]) -> None:
    """A created cluster whose last node was never asked who it is."""

    result = document["result"]
    assert isinstance(result, dict)
    if result["action"] != "added":
        raise NotApplicable
    result["host_key_fingerprints"] = result["host_key_fingerprints"][:-1]


def flip_release_state(document: dict[str, object]) -> None:
    result = document["result"]
    assert isinstance(result, dict)
    summary = result["summary"]
    summary["release_state"] = "converged" if summary["release_state"] != "converged" else "behind"


def flip_node_current(document: dict[str, object]) -> None:
    result = document["result"]
    assert isinstance(result, dict)
    node = result["nodes"][0]
    node["current"] = not node["current"] if isinstance(node["current"], bool) else True


#
# One mutation per document is enough to prove a check exists, but not to prove
# which check. These are the extra ones for rules added after the framework was
# written: without them a document whose release comparison is nonsense would be
# caught by whichever earlier assertion happened to fire first, and the rule the
# fixture is here to defend would never be exercised.
#
def _profiles(document: dict[str, object]) -> list[dict[str, object]]:
    result = document["result"]
    assert isinstance(result, dict)
    profiles = result.get("tls_profiles")
    if not profiles:
        raise NotApplicable
    return profiles


def give_a_tls_1_3_profile_a_tls_1_2_cipher(document: dict[str, object]) -> None:
    """A list its versions never use: the file would say one thing and do another."""

    for profile in _profiles(document):
        if profile["versions"] == "tls13":
            profile["tls12_ciphers"] = ["ECDHE-RSA-AES128-GCM-SHA256"]
            return
    raise NotApplicable


def reverse_a_profile_s_list(document: dict[str, object]) -> None:
    """A profile has no order of its own; the catalogue's is the one HAProxy gets."""

    for profile in _profiles(document):
        listed = profile["tls13_suites"]
        assert isinstance(listed, list)
        if len(listed) > 1:
            listed.reverse()
            return
    raise NotApplicable


def report_a_profile_from_no_stored_document(document: dict[str, object]) -> None:
    _profiles(document)
    result = document["result"]
    assert isinstance(result, dict)
    result["stored"] = False


def _node_result(document: dict[str, object], *actions: str) -> dict[str, object]:
    result = document["result"]
    assert isinstance(result, dict)
    if result["action"] not in actions:
        raise NotApplicable
    return result


def list_the_node_list_for_a_key_change(document: dict[str, object]) -> None:
    result = _node_result(document, "keys_updated")
    files = result["files"]
    assert isinstance(files, list)
    files.append("clusters.yaml")


def leave_the_node_list_out_of_its_change(document: dict[str, object]) -> None:
    files = _node_result(document, "added", "removed", "host_changed")["files"]
    assert isinstance(files, list)
    files.remove("clusters.yaml")


EXTRA_MUTATIONS: dict[str, tuple[Callable[[dict[str, object]], None], ...]] = {
    "cluster_settings": (
        give_a_tls_1_3_profile_a_tls_1_2_cipher,
        reverse_a_profile_s_list,
        report_a_profile_from_no_stored_document,
    ),
    "status": (flip_release_state, flip_node_current),
    "cert_list": (claim_current_on_an_empty_receiver, drop_the_shared_distribution_copy),
    "cluster_define": (drop_a_created_node_key,),
    "cluster_node": (
        list_the_node_list_for_a_key_change,
        leave_the_node_list_out_of_its_change,
    ),
}


def format_errors(errors: list[object]) -> str:
    lines = []
    for error in errors:
        location = "/".join(str(part) for part in error.absolute_path) or "<root>"
        lines.append(f"  {location}: {error.message}")
    return "\n".join(lines)


#
# Every `action` a schema lists, request or outcome, wherever it sits and however it is
# written (an enum, a const, a $ref to either), has a valid fixture that carries it: one
# added without one would pass every check here and be a contract nothing had read (Z-2,
# S-4). The enums are found by walking the schema, not named in a table. The check is per
# schema, not per place in it: a value listed in two places of one schema (`changes[]` and
# `jobs[]`) counts as covered when a fixture carries it in either, so the fixtures carry it
# in each (K6-k4). A command listed here must have one under the definition named, or the
# check would pass on finding nothing to check (S-3).
#
MUST_LIST_ACTIONS = {"haprion-cluster-node": "node_result"}
# A value that cannot have a valid fixture, by command, with the reason.
NO_FIXTURE_POSSIBLE: dict[str, dict[str, str]] = {}


def _resolve(
    ref: str, document: dict[str, object], schemas: dict[str, object]
) -> tuple[object, dict[str, object]]:
    """The node a `$ref` names and the schema document it lives in."""

    target, _, pointer = ref.partition("#")
    if target:
        found = schemas.get(urljoin(str(document.get("$id", "")), target))
        if not isinstance(found, dict):
            raise AssertionError(f"{ref}: no such schema among those loaded")
        document = found
    node: object = document
    for part in (piece for piece in pointer.split("/") if piece):
        part = part.replace("~1", "/").replace("~0", "~")
        if not isinstance(node, dict) or part not in node:
            raise AssertionError(f"{ref}: nothing at {pointer}")
        node = node[part]
    return node, document


def _action_values(
    node: object, document: dict[str, object], schemas: dict[str, object]
) -> set[str]:
    while isinstance(node, dict) and "$ref" in node:
        node, document = _resolve(str(node["$ref"]), document, schemas)
    if not isinstance(node, dict):
        return set()
    if isinstance(node.get("enum"), list):
        return {str(value) for value in node["enum"]}
    return {str(node["const"])} if "const" in node else set()


def action_enums(schema: object, schemas: dict[str, object] | None = None) -> dict[str, set[str]]:
    """Where the schema lists `action` values, by place in the schema, and what it lists there."""

    found: dict[str, set[str]] = {}
    if not isinstance(schema, dict):
        return found
    seen: set[tuple[str, str]] = set()

    def walk(node: object, document: dict[str, object], place: str) -> None:
        if isinstance(node, dict):
            if "$ref" in node:
                target, home = _resolve(str(node["$ref"]), document, schemas or {})
                key = (str(home.get("$id", "")), str(node["$ref"]))
                if key not in seen:
                    seen.add(key)
                    walk(
                        target, home, f"{home.get('$id', '')}{str(node['$ref']).partition('#')[2]}"
                    )
            properties = node.get("properties")
            if isinstance(properties, dict) and "action" in properties:
                values = _action_values(properties["action"], document, schemas or {})
                if values:
                    found.setdefault(place, set()).update(values)
            for name, child in node.items():
                walk(child, document, f"{place}/{name}")
        elif isinstance(node, list):
            for index, child in enumerate(node):
                walk(child, document, f"{place}[{index}]")

    walk(schema, schema, str(schema.get("$id", "")))
    return found


def _actions_carried(node: object) -> set[str]:
    """Every `action` string in a document, at any depth."""

    carried: set[str] = set()
    if isinstance(node, dict):
        for name, child in node.items():
            if name == "action" and isinstance(child, str):
                carried.add(child)
            carried |= _actions_carried(child)
    elif isinstance(node, list):
        for child in node:
            carried |= _actions_carried(child)
    return carried


def actions_without_a_fixture(
    schema: object,
    command: str,
    paths: Sequence[Path],
    schemas: dict[str, object] | None = None,
) -> list[str]:
    """The `action` values the schema lists that no valid fixture carries."""

    enums = action_enums(schema, schemas)
    if command in MUST_LIST_ACTIONS:
        definition = MUST_LIST_ACTIONS[command]
        if not any(place.endswith(f"/$defs/{definition}") for place in enums):
            raise AssertionError(f"{command}: no action enum under {definition}")
    used: set[str] = set()
    for path in paths:
        used |= _actions_carried(load_json(path))
    listed = set().union(*enums.values())
    return sorted(listed - used - set(NO_FIXTURE_POSSIBLE.get(command, {})))


def main() -> int:
    registry, schemas = build_registry()
    valid_count = 0
    invalid_count = 0
    generated_count = 0
    contract_count = 0
    exercised: set[str] = set()

    for schema_id, schema in sorted(schemas.items()):
        if schema_id.endswith("/common.schema.json"):
            continue

        command = Path(schema_id).name.removesuffix(".schema.json")
        fixture_dir = FIXTURE_ROOT / command
        valid_paths = sorted(file_state.glob(fixture_dir / "valid", "*.json"))
        if not valid_paths:
            raise AssertionError(f"{command}: at least one valid fixture is required")

        validator = Draft202012Validator(
            schema,
            registry=registry,
            format_checker=FormatChecker(),
        )

        #
        # Every outcome the schema names has a fixture of its own: one added without one
        # would pass every check here and be a contract nothing had read (Z-2).
        #
        missing = actions_without_a_fixture(schema, command, valid_paths, schemas)
        if missing:
            raise AssertionError(f"{command}: no valid fixture for action {', '.join(missing)}")

        for path in valid_paths:
            document = load_json(path)
            errors = sorted(validator.iter_errors(document), key=lambda error: list(error.path))
            if errors:
                raise AssertionError(f"{path}: expected valid fixture\n{format_errors(errors)}")
            assert isinstance(document, dict)
            operation = document["operation"]
            SEMANTIC_CHECKS[operation](document, path)
            valid_count += 1

            unsupported = deepcopy(document)
            unsupported["schema_version"] = 2
            if not list(validator.iter_errors(unsupported)):
                raise AssertionError(f"{path}: schema_version 2 must be rejected by v1")
            invalid_count += 1

            semantic_invalid = make_semantically_invalid(document)
            try:
                SEMANTIC_CHECKS[operation](semantic_invalid, path)
            except AssertionError:
                invalid_count += 1
            else:
                raise AssertionError(f"{path}: semantic mutation was not rejected")

            for mutate in EXTRA_MUTATIONS.get(str(operation), ()) if document["result"] else ():
                mutated = deepcopy(document)
                try:
                    mutate(mutated)
                except NotApplicable:
                    continue
                exercised.add(mutate.__name__)
                if mutated == document:
                    raise AssertionError(f"{path}: {mutate.__name__} changed nothing")
                try:
                    SEMANTIC_CHECKS[operation](mutated, path)
                except AssertionError:
                    invalid_count += 1
                else:
                    raise AssertionError(f"{path}: {mutate.__name__} was not rejected")

            failed = deepcopy(document)
            failed.update(
                {
                    "ok": False,
                    "outcome": "failed",
                    "cluster": None,
                    "result": None,
                    "warnings": [],
                    "error": {
                        "code": "bad_input",
                        "message": "Generated invalid-input contract test",
                    },
                }
            )
            errors = list(validator.iter_errors(failed))
            if errors:
                raise AssertionError(
                    f"{path}: generated failed envelope is invalid\n{format_errors(errors)}"
                )
            SEMANTIC_CHECKS[operation](failed, path)
            generated_count += 1

            if operation in ("publish", "revert", "deploy", "cert_deploy"):
                blocked = deepcopy(failed)
                blocked.update(
                    {
                        "cluster": document["cluster"],
                        "outcome": "blocked",
                        "error": {
                            "code": "operation_locked",
                            "message": "Another operation holds the cluster lock",
                        },
                    }
                )
                errors = list(validator.iter_errors(blocked))
                if errors:
                    raise AssertionError(
                        f"{path}: generated blocked envelope is invalid\n{format_errors(errors)}"
                    )
                generated_count += 1

        for path in sorted(file_state.glob(fixture_dir / "invalid", "*.json")):
            document = load_json(path)
            errors = list(validator.iter_errors(document))
            if not errors:
                raise AssertionError(f"{path}: expected schema validation to fail")
            invalid_count += 1

        contract_count += 1

    if contract_count == 0 or valid_count == 0 or invalid_count == 0:
        raise AssertionError("schemas plus valid and invalid coverage are required")

    #
    # A mutation that never applied to any fixture proves nothing, and looks
    # exactly like one that is quietly broken. Either the rule needs a fixture
    # shaped for it or the mutation does not belong here.
    #
    never = sorted(
        mutate.__name__
        for mutations in EXTRA_MUTATIONS.values()
        for mutate in mutations
        if mutate.__name__ not in exercised
    )
    if never:
        raise AssertionError(f"extra mutations never applied to any fixture: {', '.join(never)}")

    print(
        "contracts: OK "
        f"(contracts={contract_count}, schemas={len(schemas)}, "
        f"valid={valid_count}, generated={generated_count}, invalid={invalid_count})"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"contracts: FAILED: {exc}", file=sys.stderr)
        raise
