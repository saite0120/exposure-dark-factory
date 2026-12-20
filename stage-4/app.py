#!/usr/bin/env python3
"""Exposure stage 4 HTTP service."""

from __future__ import annotations

import copy
import functools
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import traceback
from collections import deque
from functools import cmp_to_key
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
PLAIN_RE = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})")
WREN_RE = re.compile(
    rf"({NUMBER})\.({NUMBER})\.({NUMBER})(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
HERON_RE = re.compile(
    rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc)({NUMBER})|\.(post|dev)({NUMBER}))?"
)
CRANE_RE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
HERON_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
CRANE_END = ((0,), 0)
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message

    def response(self) -> dict:
        return {"error": {"code": self.code, "message": self.message}}


def fail(status: int, code: str, message: str) -> None:
    raise ApiError(status, code, message)


def validation(message: str = "The request is invalid.") -> None:
    fail(422, "validation_failed", message)


def require_object(value, required: set[str], optional: set[str] = frozenset()) -> dict:
    if not isinstance(value, dict) or not required <= value.keys() or value.keys() - required - optional:
        validation()
    return value


def string_value(value, *, pattern=None, nonempty=True) -> str:
    if not isinstance(value, str) or (nonempty and not value) or (pattern and not pattern.fullmatch(value)):
        validation()
    return value


def integer_value(value, minimum: int, maximum: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < minimum or (
        maximum is not None and value > maximum
    ):
        validation()
    return value


def ecosystem_value(value) -> str:
    if not isinstance(value, str) or value not in ECOSYSTEMS:
        validation("The ecosystem is not supported.")
    return value


def package_key(ecosystem: str, package: str) -> str:
    return f"{ecosystem}\x1f{package}"


def split_package_key(key: str) -> tuple[str, str]:
    return tuple(key.split("\x1f", 1))


def crane_char_weight(char: str) -> int:
    return {"~": -1, ".": 300, "+": 301}.get(char, ord(char))


def crane_part(text: str) -> tuple:
    runs = [
        ((*map(crane_char_weight, letters), 0), int(digits or 0))
        for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text)
        if letters or digits
    ]
    return (*runs, CRANE_END)


def version_value(ecosystem: str, value: str) -> tuple:
    if ecosystem not in ECOSYSTEMS or not isinstance(value, str) or not value.isascii() or len(value) > 64:
        validation("The version is not valid for its ecosystem.")
    return _version_order(ecosystem, value)


@functools.lru_cache(maxsize=8192)
def _version_order(ecosystem: str, value: str) -> tuple:
    if ecosystem == "plain":
        match = PLAIN_RE.fullmatch(value)
        if not match:
            validation("The version is not valid for its ecosystem.")
        return tuple(int(part) for part in match.groups())
    if ecosystem == "wren":
        match = WREN_RE.fullmatch(value)
        if not match:
            validation("The version is not valid for its ecosystem.")
        core = tuple(int(part) for part in match.groups()[:3])
        prerelease = match.group(4)
        if prerelease is None:
            return core, 1, ()
        identifiers = []
        for identifier in prerelease.split("."):
            if re.fullmatch(r"[0-9]+", identifier):
                if not re.fullmatch(NUMBER, identifier):
                    validation("The version is not valid for its ecosystem.")
                identifiers.append((1, int(identifier)))
            else:
                identifiers.append((0, identifier))
        return core, 0, tuple(identifiers)
    if ecosystem == "heron":
        match = HERON_RE.fullmatch(value)
        if not match:
            validation("The version is not valid for its ecosystem.")
        epoch, release, prerelease, prerelease_number, post_kind, post_number = match.groups()
        release_numbers = [int(part) for part in release.split(".")]
        while release_numbers and release_numbers[-1] == 0:
            release_numbers.pop()
        kind, suffix_number = (prerelease, prerelease_number) if prerelease else (
            post_kind, post_number
        )
        return (
            int(epoch or 0),
            tuple(release_numbers),
            HERON_RANK[kind],
            int(suffix_number or 0),
        )
    match = CRANE_RE.fullmatch(value)
    if not match or re.search(r"[0-9]{10}", value):
        validation("The version is not valid for its ecosystem.")
    epoch, upstream, revision = match.groups()
    return int(epoch or 0), crane_part(upstream), crane_part(revision or "0")


def versions_same(ecosystem: str, left: str, right: str) -> bool:
    return version_value(ecosystem, left) == version_value(ecosystem, right)


def compare_versions(ecosystem: str, left: str, right: str) -> int:
    left_order = version_value(ecosystem, left)
    right_order = version_value(ecosystem, right)
    return (left_order > right_order) - (left_order < right_order)


def version_in_ranges(ecosystem: str, version: str, ranges: list[dict]) -> bool:
    parsed = version_value(ecosystem, version)
    for row in ranges:
        introduced = row["introduced"]
        fixed = row["fixed"]
        if (introduced is None or parsed >= version_value(ecosystem, introduced)) and (
            fixed is None or parsed < version_value(ecosystem, fixed)
        ):
            return True
    return False


def valid_ranges(value, ecosystem: str) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        validation()
    result = []
    for row in value:
        require_object(row, {"introduced", "fixed"})
        introduced = row["introduced"]
        fixed = row["fixed"]
        if introduced is not None:
            version_value(ecosystem, introduced)
        if fixed is not None:
            version_value(ecosystem, fixed)
        if introduced is not None and fixed is not None and (
            version_value(ecosystem, introduced) >= version_value(ecosystem, fixed)
        ):
            validation()
        result.append({"introduced": introduced, "fixed": fixed})
    return result


def valid_requires(value, ecosystem: str, package: str) -> list[dict]:
    if not isinstance(value, list) or len(value) > 10:
        validation()
    result = []
    seen = set()
    for row in value:
        require_object(row, {"package", "range"})
        required_package = string_value(row["package"], pattern=PACKAGE_RE)
        if required_package == package or required_package in seen:
            validation()
        seen.add(required_package)
        range_row = require_object(row["range"], {"introduced", "fixed"})
        result.append({
            "package": required_package,
            "range": valid_ranges([range_row], ecosystem)[0],
        })
    return result


def release_for(state: dict, identity: str, version: str) -> dict | None:
    ecosystem, package = split_package_key(identity)
    return next(
        (
            release
            for release in reversed(state["releases"])
            if release["ecosystem"] == ecosystem
            and release["package"] == package
            and versions_same(ecosystem, release["version"], version)
        ),
        None,
    )


def dependency_via(state: dict, packages: dict) -> dict[str, list[str]]:
    edges = {}
    for identity, version in packages.items():
        release = release_for(state, identity, version)
        ecosystem, _ = split_package_key(identity)
        edges[identity] = [
            package_key(ecosystem, requirement["package"])
            for requirement in (release or {}).get("requires", [])
            if package_key(ecosystem, requirement["package"]) in packages
        ]
    required = {dependency for dependencies in edges.values() for dependency in dependencies}
    via = {identity: set() for identity in packages}
    for top in sorted(set(packages) - required, key=split_package_key):
        top_name = split_package_key(top)[1]
        stack = [top]
        seen = set()
        while stack:
            identity = stack.pop()
            if identity in seen:
                continue
            seen.add(identity)
            via[identity].add(top_name)
            stack.extend(edges[identity])
    return {identity: sorted(names) for identity, names in via.items()}


def seed_history(state: dict, floor: int) -> dict:
    state["history_floor"] = floor
    for deployment in state["deployments"].values():
        deployment["initial_criticality"] = deployment["criticality"]
        deployment["initial_windows"] = list(deployment["windows"])
    for release in state["releases"]:
        release.setdefault("requires", [])
    current_via = {
        deployment_id: dependency_via(state, deployment["packages"])
        for deployment_id, deployment in state["deployments"].items()
    }
    for index in state["open_exposures"].values():
        record = state["exposures"][index]
        identity = package_key(record["ecosystem"], record["package"])
        record["via"] = current_via[record["deployment_id"]].get(identity, [])
        record["history"] = [{
            "day": floor,
            "version": record["version"],
            "via": record["via"],
        }]
    return state


def requirement_holds(state: dict, ecosystem: str, packages: dict, requirement: dict) -> bool:
    dependency = package_key(ecosystem, requirement["package"])
    version = packages.get(dependency)
    return version is not None and version_in_ranges(
        ecosystem, version, [requirement["range"]]
    )


def valid_windows(value) -> list[int]:
    if not isinstance(value, list) or not value:
        validation()
    windows = [integer_value(day, 0, 6) for day in value]
    if len(set(windows)) != len(windows):
        validation()
    return windows


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def project_timeline(state: dict, events: list[dict], end_day: int) -> dict:
    base = state.get("stage4_base")
    if base is None:
        base = copy.deepcopy(state)
        base["timeline"] = []
    projected = copy.deepcopy(base)
    projected.setdefault("acceptances", [])
    for event in sorted(events, key=lambda row: (row["day"], row["sequence"])):
        kind = event["kind"]
        body = event["body"]
        route = event["route"]
        day = event["day"]
        if kind == "release":
            ecosystem = body.get("ecosystem", "plain")
            projected["releases"].append({
                "ecosystem": ecosystem,
                "package": body["package"],
                "version": body["version"],
                "day": day,
                "yanked_day": None,
                "requires": copy.deepcopy(body.get("requires", [])),
            })
        elif kind == "advisory" and "advisory_id" in body:
            ecosystem = body.get("ecosystem", "plain")
            projected["advisories"][body["advisory_id"]] = {
                "advisory_id": body["advisory_id"],
                "ecosystem": ecosystem,
                "package": body["package"],
                "ranges": copy.deepcopy(body["ranges"]),
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
                "revision_history": [{"day": day, "ranges": copy.deepcopy(body["ranges"]), "severity": body["severity"]}],
            }
        elif kind == "amendment" and route["advisory_id"] in projected["advisories"]:
            advisory = projected["advisories"][route["advisory_id"]]
            if advisory.get("withdrawn_day") is not None:
                continue
            if "ranges" in body:
                advisory["ranges"] = copy.deepcopy(body["ranges"])
            if "severity" in body:
                advisory["severity"] = body["severity"]
            advisory["amended_day"] = day
            advisory.setdefault("revision_history", []).append({
                "day": day,
                "ranges": copy.deepcopy(advisory["ranges"]),
                "severity": advisory["severity"],
            })
        elif kind == "withdrawal" and route["advisory_id"] in projected["advisories"]:
            advisory = projected["advisories"][route["advisory_id"]]
            advisory["withdrawn_day"] = day
        elif kind == "exploited" and route["advisory_id"] in projected["advisories"]:
            advisory = projected["advisories"][route["advisory_id"]]
            advisory["exploited_day"] = body.get("since", day)
        elif kind == "acceptance":
            projected.setdefault("acceptances", []).append({
                "deployment_id": body["deployment_id"],
                "advisory_id": body["advisory_id"],
                "from": day,
                "until": body["until"],
            })
        elif kind == "scan":
            deployment_id = route["deployment_id"]
            if deployment_id not in projected["deployments"]:
                continue
            deployment = projected["deployments"][deployment_id]
            deployment["scans"].append({
                "day": day,
                "packages": [
                    {
                        "ecosystem": item.get("ecosystem", "plain"),
                        "package": item["package"],
                        "version": item["version"],
                    }
                    for item in body["packages"]
                ],
            })
        elif kind == "change":
            deployment_id = route["deployment_id"]
            if deployment_id not in projected["deployments"]:
                continue
            deployment = projected["deployments"][deployment_id]
            if "criticality" in body:
                deployment["criticality"] = body["criticality"]
            if "windows" in body:
                deployment["windows"] = copy.deepcopy(body["windows"])
            deployment["changes"].append({
                "day": day,
                "criticality": deployment["criticality"],
                "windows": copy.deepcopy(deployment["windows"]),
            })
        projected["highest_day"] = max(projected["highest_day"], day)
        for deployment in projected["deployments"].values():
            packages, last_scan_day = deployment_packages_at(deployment, day)
            deployment["packages"] = packages
            deployment["last_scan_day"] = last_scan_day
        refresh_exposures(projected, day)
    projected["highest_day"] = end_day
    for deployment in projected["deployments"].values():
        packages, last_scan_day = deployment_packages_at(deployment, end_day)
        deployment["packages"] = packages
        deployment["last_scan_day"] = last_scan_day
    refresh_exposures(projected, end_day)
    return projected


def state_as_known(state: dict, known: int) -> dict:
    cutoff = next(
        (index for index, event in enumerate(state.get("timeline", []))
         if event["day"] > known),
        len(state.get("timeline", [])),
    )
    events = state.get("timeline", [])[:cutoff]
    return project_timeline(state, events, known)


def empty_state() -> dict:
    return {
        "teams": {},
        "feed_token": None,
        "scanner_token": None,
        "ops_token": None,
        "used_tokens": [],
        "token_history": [],
        "deployments": {},
        "releases": [],
        "advisories": {},
        "exposures": [],
        "open_exposures": {},
        "plans": {},
        "freezes": [],
        "highest_day": 0,
        "history_floor": 0,
        "acceptances": [],
        "timeline": [],
        "stage4_base": None,
        "idempotency": {},
    }


class StateStore:
    def __init__(self):
        configured = os.environ.get("EXPOSURE_DB")
        if configured:
            self.path = configured
        else:
            data_dir = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(__file__), "data"))
            self.path = os.path.join(data_dir, "exposure.sqlite3")
        os.makedirs(os.path.dirname(os.path.abspath(self.path)), exist_ok=True)
        self.lock = threading.RLock()
        self.db = sqlite3.connect(self.path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("CREATE TABLE IF NOT EXISTS service_state (id INTEGER PRIMARY KEY CHECK (id = 1), payload TEXT NOT NULL)")
        self.db.execute("CREATE TABLE IF NOT EXISTS service_meta (id INTEGER PRIMARY KEY CHECK (id = 1), secret TEXT NOT NULL)")
        row = self.db.execute("SELECT payload FROM service_state WHERE id = 1").fetchone()
        self.state = json.loads(row[0]) if row else empty_state()
        meta = self.db.execute("SELECT secret FROM service_meta WHERE id = 1").fetchone()
        if meta:
            self.secret = meta[0]
        else:
            self.secret = secrets.token_hex(32)
            self.db.execute("INSERT INTO service_meta (id, secret) VALUES (1, ?)", (self.secret,))
            self.db.commit()
        if not row:
            self.save()

    def save(self) -> None:
        payload = canonical(self.state)
        with self.db:
            self.db.execute(
                "INSERT INTO service_state (id, payload) VALUES (1, ?) "
                "ON CONFLICT(id) DO UPDATE SET payload = excluded.payload",
                (payload,),
            )

    def export_document(self) -> dict:
        payload = canonical(self.state)
        signature = hmac.new(self.secret.encode(), payload.encode(), hashlib.sha256).hexdigest()
        return {"format": "exposure-stage-4", "state": self.state, "signature": signature}

    def import_document(self, document) -> None:
        require_object(document, {"format", "state", "signature"})
        if not isinstance(document["state"], dict) or not isinstance(document["signature"], str):
            validation("The import document is not a valid service export.")
        if document["format"] == "exposure-stage-1":
            self.state = self.import_stage1_state(document["state"], document["signature"])
        elif document["format"] == "exposure-stage-2":
            self.state = self.import_stage2_state(document["state"], document["signature"])
        elif document["format"] == "exposure-stage-4":
            expected = hmac.new(
                self.secret.encode(), canonical(document["state"]).encode(), hashlib.sha256
            ).hexdigest()
            if not hmac.compare_digest(document["signature"], expected):
                validation("The import document is not a valid service export.")
            if document["state"].keys() != set(empty_state()):
                validation("The import document is not a valid service export.")
            self.state = document["state"]
        elif document["format"] == "exposure-stage-3":
            if not re.fullmatch(r"[0-9a-f]{64}", document["signature"]):
                validation("The import document is not a valid service export.")
            stage3_keys = set(empty_state()) - {"acceptances", "timeline", "stage4_base"}
            if document["state"].keys() != stage3_keys:
                validation("The import document is not a valid service export.")
            self.state = document["state"]
            self.state["acceptances"] = []
            self.state["timeline"] = []
            for advisory in self.state["advisories"].values():
                advisory.setdefault("amended_day", None)
                advisory.setdefault("withdrawn_day", None)
                advisory.setdefault("revision_history", [{
                    "day": advisory["published_day"],
                    "ranges": copy.deepcopy(advisory["ranges"]),
                    "severity": advisory["severity"],
                }])
            self.state["history_floor"] = self.state["highest_day"]
            self.state["stage4_base"] = copy.deepcopy(self.state)
        else:
            validation("The import document is not a valid service export.")
        if document["format"] in ("exposure-stage-1", "exposure-stage-2"):
            self.state.setdefault("acceptances", [])
            self.state.setdefault("timeline", [])
            self.state.setdefault("stage4_base", copy.deepcopy(self.state))
            for advisory in self.state["advisories"].values():
                advisory.setdefault("amended_day", None)
                advisory.setdefault("withdrawn_day", None)
                advisory.setdefault("revision_history", [{
                    "day": advisory["published_day"],
                    "ranges": copy.deepcopy(advisory["ranges"]),
                    "severity": advisory["severity"],
                }])
        self.save()

    def import_stage2_state(self, legacy: dict, signature: str) -> dict:
        legacy_keys = set(empty_state()) - {"history_floor", "acceptances", "timeline", "stage4_base"}
        if legacy.keys() != legacy_keys or not re.fullmatch(r"[0-9a-f]{64}", signature):
            validation("The import document is not a valid stage-2 export.")
        if (
            not isinstance(legacy["teams"], dict)
            or not isinstance(legacy["deployments"], dict)
            or not isinstance(legacy["releases"], list)
            or not isinstance(legacy["advisories"], dict)
            or not isinstance(legacy["exposures"], list)
            or not isinstance(legacy["open_exposures"], dict)
            or not isinstance(legacy["plans"], dict)
            or not isinstance(legacy["idempotency"], dict)
            or isinstance(legacy["highest_day"], bool)
            or not isinstance(legacy["highest_day"], int)
            or legacy["highest_day"] < 0
        ):
            validation("The import document is not a valid stage-2 export.")
        state = copy.deepcopy(legacy)
        for release in state["releases"]:
            release["requires"] = []
        return seed_history(state, state["highest_day"])

    def import_stage1_state(self, legacy: dict, signature: str) -> dict:
        legacy_keys = set(empty_state()) - {"freezes", "history_floor", "acceptances", "timeline", "stage4_base"}
        if legacy.keys() != legacy_keys or not re.fullmatch(r"[0-9a-f]{64}", signature):
            validation("The import document is not a valid stage-1 export.")
        if (
            not isinstance(legacy["teams"], dict)
            or not isinstance(legacy["deployments"], dict)
            or not isinstance(legacy["releases"], list)
            or not isinstance(legacy["advisories"], dict)
            or not isinstance(legacy["exposures"], list)
            or not isinstance(legacy["open_exposures"], dict)
            or not isinstance(legacy["plans"], dict)
            or not isinstance(legacy["idempotency"], dict)
            or isinstance(legacy["highest_day"], bool)
            or not isinstance(legacy["highest_day"], int)
            or legacy["highest_day"] < 0
        ):
            validation("The import document is not a valid stage-1 export.")
        state = copy.deepcopy(legacy)
        try:
            for deployment in state["deployments"].values():
                deployment["packages"] = {
                    package_key("plain", package): version
                    for package, version in deployment["packages"].items()
                }
                for scan in deployment["scans"]:
                    scan["packages"] = [
                        {"ecosystem": "plain", **item} for item in scan["packages"]
                    ]
            for release in state["releases"]:
                release["ecosystem"] = "plain"
                release["yanked_day"] = None
                release["requires"] = []
            for advisory in state["advisories"].values():
                advisory["ecosystem"] = "plain"
            for exposure in state["exposures"]:
                exposure["ecosystem"] = "plain"
            for plan in state["plans"].values():
                for upgrade in plan["upgrades"]:
                    upgrade["ecosystem"] = "plain"
            state["freezes"] = []
            return seed_history(state, state["highest_day"])
        except (KeyError, AttributeError, TypeError):
            validation("The import document is not a valid stage-1 export.")


def token_caller(state: dict, header: str | None) -> str:
    if not isinstance(header, str) or not header.startswith("Bearer "):
        fail(401, "unauthenticated", "A valid bearer token is required.")
    token = header[7:]
    if not token:
        fail(401, "unauthenticated", "A valid bearer token is required.")
    for role in ("feed", "scanner", "ops"):
        if state[f"{role}_token"] == token:
            return role
    for team_id, team in state["teams"].items():
        if team["token"] == token:
            return f"team:{team_id}"
    fail(401, "unauthenticated", "A valid bearer token is required.")


def require_role(caller: str, *allowed: str) -> None:
    role = caller.split(":", 1)[0]
    if role not in allowed:
        fail(403, "forbidden", "This caller is not allowed to perform this operation.")


def deployment_settings_at(state: dict, deployment_id: str, day: int) -> tuple[int, list[int]]:
    deployment = state["deployments"][deployment_id]
    criticality = deployment.get("initial_criticality", deployment["criticality"])
    windows = list(deployment.get("initial_windows", deployment["windows"]))
    for change in deployment["changes"]:
        if change["day"] <= day:
            criticality = change["criticality"]
            windows = list(change["windows"])
    return criticality, windows


def deployment_packages_at(deployment: dict, day: int) -> tuple[dict, int | None]:
    latest = None
    for index, scan in enumerate(deployment["scans"]):
        if scan["day"] <= day and (
            latest is None or (scan["day"], index) > (latest[1]["day"], latest[0])
        ):
            latest = (index, scan)
    if latest is None:
        return {}, None
    scan = latest[1]
    return {
        package_key(item["ecosystem"], item["package"]): item["version"]
        for item in scan["packages"]
    }, scan["day"]


def deployment_view(state: dict, deployment_id: str, as_of: int | None = None) -> dict:
    deployment = state["deployments"][deployment_id]
    if as_of is None:
        criticality = deployment["criticality"]
        windows = deployment["windows"]
        running = deployment["packages"]
        last_scan_day = deployment["last_scan_day"]
    else:
        criticality, windows = deployment_settings_at(state, deployment_id, as_of)
        running, last_scan_day = deployment_packages_at(deployment, as_of)
    packages = []
    for key, version in sorted(
        running.items(),
        key=lambda item: split_package_key(item[0]),
    ):
        ecosystem, package = split_package_key(key)
        packages.append({"ecosystem": ecosystem, "package": package, "version": version})
    return {
        "deployment_id": deployment_id,
        "team_id": deployment["team_id"],
        "criticality": criticality,
        "windows": windows,
        "packages": packages,
        "last_scan_day": last_scan_day,
    }


def exposure_key(deployment_id: str, advisory_id: str) -> str:
    return f"{deployment_id}\x1f{advisory_id}"


def fix_by(opened_day: int, severity: int) -> int:
    duration = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
    return opened_day + duration


def exposure_snapshot(record: dict, day: int) -> dict | None:
    snapshot = None
    for change in record.get("history", []):
        if change["day"] <= day:
            snapshot = change
    return snapshot


def refresh_exposures(
    state: dict,
    day: int,
    deployment_ids: set[str] | None = None,
    package_filter: str | None = None,
) -> None:
    eligible = {}
    deployments = state["deployments"].items()
    if deployment_ids is not None:
        deployments = ((key, state["deployments"][key]) for key in deployment_ids)
    for deployment_id, deployment in deployments:
        via_by_package = dependency_via(state, deployment["packages"])
        for key, version in deployment["packages"].items():
            ecosystem, package = split_package_key(key)
            if package_filter is not None and key != package_filter:
                continue
            for advisory_id, advisory in state["advisories"].items():
                if (
                    advisory["ecosystem"] == ecosystem
                    and advisory["package"] == package
                    and (
                        advisory.get("withdrawn_day") is None
                        or day < advisory["withdrawn_day"]
                    )
                    and version_in_ranges(ecosystem, version, advisory["ranges"])
                ):
                    eligible[exposure_key(deployment_id, advisory_id)] = (
                        deployment_id,
                        advisory_id,
                        ecosystem,
                        package,
                        version,
                        via_by_package.get(key, []),
                    )
    for key, index in list(state["open_exposures"].items()):
        record = state["exposures"][index]
        in_scope = (deployment_ids is None or record["deployment_id"] in deployment_ids) and (
            package_filter is None
            or package_key(record["ecosystem"], record["package"]) == package_filter
        )
        if in_scope and key not in eligible:
            state["open_exposures"].pop(key)
            record["open"] = False
            record["closed_day"] = day
    for key, (deployment_id, advisory_id, ecosystem, package, version, via) in eligible.items():
        if key in state["open_exposures"]:
            record = state["exposures"][state["open_exposures"][key]]
            if record["version"] != version or record.get("via") != via:
                record["version"] = version
                record["via"] = via
                record.setdefault("history", []).append({
                    "day": day,
                    "version": version,
                    "via": via,
                })
            continue
        advisory = state["advisories"][advisory_id]
        record = {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "ecosystem": ecosystem,
            "package": package,
            "version": version,
            "via": via,
            "opened_day": day,
            "fix_by": fix_by(day, advisory["severity"]),
            "open": True,
            "closed_day": None,
            "history": [{"day": day, "version": version, "via": via}],
        }
        state["open_exposures"][key] = len(state["exposures"])
        state["exposures"].append(record)


def acceptance_until(state: dict, deployment_id: str, advisory_id: str, day: int) -> int | None:
    covering = [
        row["until"] for row in state.get("acceptances", [])
        if row["deployment_id"] == deployment_id
        and row["advisory_id"] == advisory_id
        and row["from"] <= day <= row["until"]
    ]
    return max(covering) if covering else None


def advisory_state_at(advisory: dict, day: int) -> tuple[list, int]:
    history = advisory.get("revision_history", [])
    applicable = [row for row in history if row["day"] <= day]
    if applicable:
        row = applicable[-1]
        return copy.deepcopy(row["ranges"]), row["severity"]
    return copy.deepcopy(advisory["ranges"]), advisory["severity"]


def public_exposure(state: dict, record: dict, day: int | None = None) -> dict:
    advisory = state["advisories"][record["advisory_id"]]
    day = state["highest_day"] if day is None else day
    snapshot = exposure_snapshot(record, day)
    version = record["version"] if snapshot is None else snapshot["version"]
    via = record.get("via", []) if snapshot is None else snapshot["via"]
    exploited_day = advisory["exploited_day"]
    _, severity = advisory_state_at(advisory, day)
    fix = fix_by(record["opened_day"], severity)
    accepted_until = acceptance_until(state, record["deployment_id"], record["advisory_id"], day)
    return {
        "deployment_id": record["deployment_id"],
        "advisory_id": record["advisory_id"],
        "ecosystem": record["ecosystem"],
        "package": record["package"],
        "version": version,
        "via": via,
        "opened_day": record["opened_day"],
        "fix_by": fix,
        "exploited": exploited_day is not None and exploited_day <= day,
        "overdue": day > fix and accepted_until is None,
        "accepted_until": accepted_until,
    }


def risk_weight(state: dict, record: dict, day: int) -> int:
    accepted_until = acceptance_until(
        state, record["deployment_id"], record["advisory_id"], day
    )
    if accepted_until is not None:
        return 0
    criticality, _ = deployment_settings_at(state, record["deployment_id"], day)
    advisory = state["advisories"][record["advisory_id"]]
    _, severity = advisory_state_at(advisory, day)
    due = fix_by(record["opened_day"], severity)
    multiplier = 10 if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day else 1
    if day > due:
        multiplier *= 5
    return criticality * severity * multiplier


def current_open_records(state: dict) -> list[dict]:
    return [state["exposures"][index] for index in state["open_exposures"].values()]


def open_records_at(state: dict, day: int) -> list[tuple[dict, dict]]:
    records = []
    for record in state["exposures"]:
        if record["opened_day"] > day or (
            record["closed_day"] is not None and record["closed_day"] <= day
        ):
            continue
        snapshot = exposure_snapshot(record, day)
        if snapshot is not None:
            records.append((record, snapshot))
    return records


def parse_as_of(state: dict, value: str | None) -> int | None:
    if value is None:
        return None
    if not re.fullmatch(r"[0-9]+", value):
        validation()
    day = int(value)
    if day < state["history_floor"] or day > state["highest_day"]:
        validation()
    return day


def plan_cost(upgrades: list[dict]) -> int:
    shared = {
        (
            upgrade["ecosystem"],
            upgrade["package"],
            version_value(upgrade["ecosystem"], upgrade["version"]),
        )
        for upgrade in upgrades
        if upgrade["ecosystem"] != "plain"
    }
    return len(shared) + sum(upgrade["ecosystem"] == "plain" for upgrade in upgrades)


def newer_releases(
    state: dict,
    deployment_id: str,
    identity: str,
    selected_pairs: set[tuple[str, str]],
    wanted_range: dict | None = None,
) -> list[dict]:
    deployment = state["deployments"][deployment_id]
    current = deployment["packages"].get(identity)
    if current is None or (deployment_id, identity) in selected_pairs:
        return []
    ecosystem, package = split_package_key(identity)
    candidates = [
        release
        for release in state["releases"]
        if release["ecosystem"] == ecosystem
        and release["package"] == package
        and release["yanked_day"] is None
        and compare_versions(ecosystem, current, release["version"]) < 0
        and (
            wanted_range is None
            or version_in_ranges(ecosystem, release["version"], [wanted_range])
        )
    ]
    candidates.sort(
        key=cmp_to_key(
            lambda left, right: compare_versions(
                ecosystem, left["version"], right["version"]
            )
        )
    )
    return candidates


def dependency_issue(state: dict, deployment_id: str, upgrades: list[dict]):
    running = dict(state["deployments"][deployment_id]["packages"])
    moved = set()
    for upgrade in upgrades:
        if upgrade["deployment_id"] == deployment_id:
            identity = package_key(upgrade["ecosystem"], upgrade["package"])
            running[identity] = upgrade["version"]
            moved.add(identity)
    for identity, version in running.items():
        release = release_for(state, identity, version)
        ecosystem, _ = split_package_key(identity)
        for requirement in (release or {}).get("requires", []):
            dependency = package_key(ecosystem, requirement["package"])
            if (identity in moved or dependency in moved) and not requirement_holds(
                state, ecosystem, running, requirement
            ):
                return identity, dependency, requirement
    return None


def fixing_set(
    state: dict,
    upgrades: list[dict],
    slots: int,
    selected_pairs: set[tuple[str, str]],
    deployment_id: str,
    identity: str,
    targets: list[dict],
) -> list[dict] | None:
    deployment = state["deployments"][deployment_id]
    for target in targets:
        if (deployment_id, identity) in selected_pairs:
            return None
        initial = {identity: target["version"]}
        pending = deque([initial])
        seen = set()
        while pending:
            chosen = pending.popleft()
            signature = tuple(sorted(chosen.items()))
            if signature in seen:
                continue
            seen.add(signature)
            extra = [
                {
                    "deployment_id": deployment_id,
                    "ecosystem": split_package_key(package)[0],
                    "package": split_package_key(package)[1],
                    "version": version,
                }
                for package, version in chosen.items()
            ]
            combined = upgrades + extra
            if plan_cost(combined) > slots:
                continue
            issue = dependency_issue(state, deployment_id, combined)
            if issue is None:
                return extra
            holder, dependency, wanted = issue
            options = []
            if dependency not in selected_pairs:
                options.extend(
                    (dependency, release["version"])
                    for release in newer_releases(
                        state, deployment_id, dependency, selected_pairs, wanted["range"]
                    )
                    if chosen.get(dependency) != release["version"]
                )
            if holder not in selected_pairs:
                options.extend(
                    (holder, release["version"])
                    for release in newer_releases(
                        state, deployment_id, holder, selected_pairs
                    )
                    if chosen.get(holder) != release["version"]
                )
            for package, version in options:
                pending.append({**chosen, package: version})
    return None


def make_plan(state: dict, day: int, slots: int) -> list[dict]:
    records = sorted(
        (
            record
            for record in current_open_records(state)
            if acceptance_until(
                state, record["deployment_id"], record["advisory_id"], day
            ) is None
        ),
        key=lambda record: (
            -risk_weight(state, record, day),
            record["deployment_id"],
            record["advisory_id"],
        ),
    )
    upgrades = []
    selected_pairs = set()

    def eligible(record: dict) -> bool:
        deployment_id = record["deployment_id"]
        deployment = state["deployments"][deployment_id]
        return day % 7 in deployment["windows"] and not any(
            freeze["deployment_id"] == deployment_id
            and freeze["from"] <= day <= freeze["until"]
            for freeze in state["freezes"]
        )

    def fixing_targets(record: dict) -> list[dict]:
        deployment = state["deployments"][record["deployment_id"]]
        ecosystem = record["ecosystem"]
        identity = package_key(ecosystem, record["package"])
        running = deployment["packages"].get(identity)
        if running is None:
            return []
        targets = [
            release
            for release in state["releases"]
            if release["ecosystem"] == ecosystem
            and release["package"] == record["package"]
            and release["yanked_day"] is None
            and compare_versions(ecosystem, running, release["version"]) < 0
            and not version_in_ranges(ecosystem, release["version"], state["advisories"][
                record["advisory_id"]
            ]["ranges"])
        ]
        targets.sort(
            key=cmp_to_key(
                lambda left, right: compare_versions(
                    ecosystem, left["version"], right["version"]
                )
            )
        )
        return targets

    while True:
        added = False
        for record in records:
            deployment_id = record["deployment_id"]
            identity = package_key(record["ecosystem"], record["package"])
            pair = (deployment_id, identity)
            if pair in selected_pairs or not eligible(record):
                continue
            for target in fixing_targets(record):
                candidate = {
                    "deployment_id": deployment_id,
                    "ecosystem": record["ecosystem"],
                    "package": record["package"],
                    "version": target["version"],
                }
                combined = upgrades + [candidate]
                if plan_cost(combined) <= slots and dependency_issue(
                    state, deployment_id, combined
                ) is None:
                    upgrades.append(candidate)
                    selected_pairs.add(pair)
                    added = True
                    break
            if added:
                break
        if added:
            continue

        for record in records:
            deployment_id = record["deployment_id"]
            identity = package_key(record["ecosystem"], record["package"])
            pair = (deployment_id, identity)
            if pair in selected_pairs or not eligible(record):
                continue
            candidate_set = fixing_set(
                state,
                upgrades,
                slots,
                selected_pairs,
                deployment_id,
                identity,
                fixing_targets(record),
            )
            if candidate_set:
                upgrades.extend(candidate_set)
                selected_pairs.update(
                    (upgrade["deployment_id"], package_key(
                        upgrade["ecosystem"], upgrade["package"]
                    ))
                    for upgrade in candidate_set
                )
                added = True
                break
        if not added:
            return upgrades


def validate_reset(body) -> dict:
    require_object(body, {"teams", "deployments", "feed_token", "scanner_token", "ops_token"})
    if not isinstance(body["teams"], list) or not isinstance(body["deployments"], list):
        validation()
    if len(body["teams"]) > 20 or len(body["deployments"]) > 300:
        validation()
    teams = {}
    deployments = {}
    tokens = []
    for row in body["teams"]:
        require_object(row, {"team_id", "token"})
        team_id = string_value(row["team_id"], pattern=ID_RE)
        token = string_value(row["token"])
        if team_id in teams:
            validation()
        teams[team_id] = {"token": token}
        tokens.append(token)
    for row in body["deployments"]:
        require_object(row, {"deployment_id", "team_id", "criticality", "windows"})
        deployment_id = string_value(row["deployment_id"], pattern=ID_RE)
        team_id = string_value(row["team_id"], pattern=ID_RE)
        if deployment_id in deployments or team_id not in teams:
            validation()
        criticality = integer_value(row["criticality"], 1, 5)
        windows = valid_windows(row["windows"])
        deployments[deployment_id] = {
            "team_id": team_id,
            "criticality": criticality,
            "windows": windows,
            "initial_criticality": criticality,
            "initial_windows": list(windows),
            "packages": {},
            "last_scan_day": None,
            "scans": [],
            "changes": [],
        }
    role_tokens = {}
    for role in ("feed", "scanner", "ops"):
        role_tokens[role] = string_value(body[f"{role}_token"])
        tokens.append(role_tokens[role])
    if len(set(tokens)) != len(tokens):
        validation()
    state = empty_state()
    state["teams"] = teams
    state["deployments"] = deployments
    state["feed_token"] = role_tokens["feed"]
    state["scanner_token"] = role_tokens["scanner"]
    state["ops_token"] = role_tokens["ops"]
    state["used_tokens"] = tokens
    state["token_history"] = [{"token": token, "caller": "initial"} for token in tokens]
    state["stage4_base"] = copy.deepcopy(state)
    return state


def validate_body(path: str, body) -> tuple[str, int]:
    if path == "/releases":
        require_object(body, {"package", "version", "day"}, {"ecosystem", "requires"})
        ecosystem = ecosystem_value(body.get("ecosystem", "plain"))
        package = string_value(body["package"], pattern=PACKAGE_RE)
        version_value(ecosystem, body["version"])
        valid_requires(body.get("requires", []), ecosystem, package)
        return body["package"], integer_value(body["day"], 0)
    if path == "/advisories":
        require_object(
            body,
            {"advisory_id", "package", "ranges", "severity", "likelihood", "day"},
            {"ecosystem"},
        )
        ecosystem = ecosystem_value(body.get("ecosystem", "plain"))
        string_value(body["advisory_id"], pattern=ID_RE)
        string_value(body["package"], pattern=PACKAGE_RE)
        valid_ranges(body["ranges"], ecosystem)
        integer_value(body["severity"], 0, 100)
        integer_value(body["likelihood"], 0, 1000)
        return "advisory", integer_value(body["day"], 0)
    if path == "/yanks":
        require_object(body, {"package", "version", "day"}, {"ecosystem"})
        ecosystem = ecosystem_value(body.get("ecosystem", "plain"))
        string_value(body["package"], pattern=PACKAGE_RE)
        version_value(ecosystem, body["version"])
        return "yank", integer_value(body["day"], 0)
    if path == "/freezes":
        require_object(body, {"deployment_id", "from", "until", "day"})
        string_value(body["deployment_id"], pattern=ID_RE)
        day = integer_value(body["day"], 0)
        freeze_from = integer_value(body["from"], day)
        integer_value(body["until"], freeze_from)
        return "freeze", day
    if path.endswith("/exploited"):
        require_object(body, {"day"}, {"since"})
        day = integer_value(body["day"], 0)
        if "since" in body:
            since = integer_value(body["since"], 0, day)
            if since > day:
                validation()
        return "exploited", day
    if path.endswith("/amendments"):
        require_object(body, {"day"}, {"ranges", "severity"})
        if "ranges" not in body and "severity" not in body:
            validation()
        day = integer_value(body["day"], 0)
        if "ranges" in body:
            # Ecosystem is advisory-specific; validate after route lookup.
            if not isinstance(body["ranges"], list):
                validation()
        if "severity" in body:
            integer_value(body["severity"], 0, 100)
        return "amendment", day
    if path.endswith("/withdrawal"):
        require_object(body, {"day"})
        return "withdrawal", integer_value(body["day"], 0)
    if path == "/acceptances":
        require_object(body, {"deployment_id", "advisory_id", "until", "day"})
        string_value(body["deployment_id"], pattern=ID_RE)
        string_value(body["advisory_id"], pattern=ID_RE)
        day = integer_value(body["day"], 0)
        until = integer_value(body["until"], day)
        return "acceptance", day
    if path.endswith("/scans"):
        require_object(body, {"day", "packages"})
        day = integer_value(body["day"], 0)
        if not isinstance(body["packages"], list):
            validation()
        seen = set()
        for item in body["packages"]:
            require_object(item, {"package", "version"}, {"ecosystem"})
            ecosystem = ecosystem_value(item.get("ecosystem", "plain"))
            package = string_value(item["package"], pattern=PACKAGE_RE)
            version_value(ecosystem, item["version"])
            identity = package_key(ecosystem, package)
            if identity in seen:
                validation()
            seen.add(identity)
        return "scan", day
    if path.endswith("/changes"):
        require_object(body, {"day"}, {"criticality", "windows"})
        if "criticality" not in body and "windows" not in body:
            validation()
        day = integer_value(body["day"], 0)
        if "criticality" in body:
            integer_value(body["criticality"], 1, 5)
        if "windows" in body:
            valid_windows(body["windows"])
        return "change", day
    if path == "/tokens":
        require_object(body, {"token", "day"}, {"role", "team_id"})
        if ("role" in body) == ("team_id" in body):
            validation()
        string_value(body["token"])
        if "role" in body and body["role"] not in ("feed", "scanner"):
            validation()
        if "team_id" in body:
            string_value(body["team_id"], pattern=ID_RE)
        return "token", integer_value(body["day"], 0)
    if path == "/plans":
        require_object(body, {"day", "slots"})
        integer_value(body["slots"], 0, 1000)
        return "plan", integer_value(body["day"], 0)
    validation()


class ExposureHandler(BaseHTTPRequestHandler):
    server_version = "ExposureStage4/1.0"
    store: StateStore

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))

    def send_json(self, status: int, value: dict | None = None) -> None:
        payload = b"" if value is None else json.dumps(value, separators=(",", ":")).encode()
        self.send_response(status)
        if value is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if payload:
            self.wfile.write(payload)

    def send_error_response(self, error: ApiError) -> None:
        self.send_json(error.status, error.response())

    def read_body(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            validation("The request body is malformed.")
        if size < 0 or size > 16 * 1024 * 1024:
            validation("The request body is malformed.")
        try:
            raw = self.rfile.read(size)
            return json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            validation("The request body is malformed.")

    def do_GET(self):
        try:
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            if path == "/health":
                self.send_json(200, {"status": "ok"})
                return
            if path == "/dashboard":
                dashboard = Path(__file__).with_name("dashboard.html")
                if not dashboard.is_file():
                    fail(503, "service_unavailable", "The dashboard is not available.")
                payload = dashboard.read_bytes()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            with self.store.lock:
                state = self.store.state
                if path == "/_test/export":
                    result = self.store.export_document()
                else:
                    result = self.get_operation(state, path, parsed.query)
            self.send_json(200, result)
        except ApiError as error:
            self.send_error_response(error)
        except Exception:
            traceback.print_exc()
            self.send_error_response(ApiError(500, "internal_error", "The service could not complete the request."))

    def do_POST(self):
        try:
            parsed = urlsplit(self.path)
            path = unquote(parsed.path)
            if path == "/_test/reset":
                body = self.read_body()
                fresh = validate_reset(body)
                with self.store.lock:
                    self.store.state = fresh
                    self.store.save()
                self.send_json(204)
                return
            if path == "/_test/import":
                body = self.read_body()
                with self.store.lock:
                    self.store.import_document(body)
                self.send_json(204)
                return
            with self.store.lock:
                state = self.store.state
                caller = token_caller(state, self.headers.get("Authorization"))
                route = self.post_route(path)
                if route["role"] == "ops_or_team":
                    if caller.split(":", 1)[0] not in ("ops", "team"):
                        fail(403, "forbidden", "This caller is not allowed to perform this operation.")
                elif route["role"] == "team_or_ops":
                    if caller.split(":", 1)[0] not in ("team", "ops"):
                        fail(403, "forbidden", "This caller is not allowed to perform this operation.")
                else:
                    require_role(caller, route["role"])
                if "deployment_id" in route:
                    self.require_deployment(state, caller, route["deployment_id"])
                if "advisory_id" in route and route["advisory_id"] not in state["advisories"]:
                    fail(404, "not_found", "The advisory was not found.")
                body = self.read_body()
                _, day = validate_body(path, body)
                response = self.idempotent_mutation(state, caller, path, body, day, route)
            self.send_json(response[0], response[1])
        except ApiError as error:
            self.send_error_response(error)
        except Exception:
            traceback.print_exc()
            self.send_error_response(ApiError(500, "internal_error", "The service could not complete the request."))

    def post_route(self, path: str) -> dict:
        if path == "/releases":
            return {"role": "feed", "kind": "release"}
        if path == "/advisories":
            return {"role": "feed", "kind": "advisory"}
        if path == "/yanks":
            return {"role": "feed", "kind": "yank"}
        if path == "/freezes":
            return {"role": "ops_or_team", "kind": "freeze"}
        if path == "/tokens":
            return {"role": "ops", "kind": "token"}
        if path == "/plans":
            return {"role": "ops", "kind": "plan"}
        if path == "/acceptances":
            return {"role": "team_or_ops", "kind": "acceptance"}
        match = re.fullmatch(r"/advisories/([^/]+)/amendments", path)
        if match:
            return {"role": "feed", "kind": "amendment", "advisory_id": match.group(1)}
        match = re.fullmatch(r"/advisories/([^/]+)/withdrawal", path)
        if match:
            return {"role": "feed", "kind": "withdrawal", "advisory_id": match.group(1)}
        match = re.fullmatch(r"/advisories/([^/]+)/exploited", path)
        if match:
            return {"role": "feed", "kind": "exploited", "advisory_id": match.group(1)}
        match = re.fullmatch(r"/deployments/([^/]+)/scans", path)
        if match:
            return {"role": "scanner", "kind": "scan", "deployment_id": match.group(1)}
        match = re.fullmatch(r"/deployments/([^/]+)/changes", path)
        if match:
            return {"role": "ops", "kind": "change", "deployment_id": match.group(1)}
        fail(404, "not_found", "The requested resource was not found.")

    def require_deployment(self, state: dict, caller: str, deployment_id: str) -> dict:
        if not ID_RE.fullmatch(deployment_id) or deployment_id not in state["deployments"]:
            fail(404, "not_found", "The deployment was not found.")
        deployment = state["deployments"][deployment_id]
        if caller.startswith("team:") and deployment["team_id"] != caller[5:]:
            fail(404, "not_found", "The deployment was not found.")
        return deployment

    def get_operation(self, state: dict, path: str, raw_query: str) -> dict:
        if path == "/_test/reset" or path == "/_test/import":
            fail(404, "not_found", "The requested resource was not found.")
        caller = token_caller(state, self.headers.get("Authorization"))
        if path == "/summary":
            require_role(caller, "ops")
            query = parse_qs(raw_query, keep_blank_values=True, strict_parsing=False)
            if query.keys() - {"as_of", "known"} or any(len(values) != 1 for values in query.values()):
                validation()
            as_of = parse_as_of(state, query.get("as_of", [None])[0])
            if "known" in query:
                if "as_of" not in query:
                    validation()
                known = parse_as_of(state, query["known"][0])
                if known is None or known < (as_of if as_of is not None else 0) or known > state["highest_day"]:
                    validation()
                state = state_as_known(state, known)
                as_of = parse_as_of(state, query["as_of"][0])
            day = state["highest_day"] if as_of is None else as_of
            records = current_open_records(state) if as_of is None else [
                record for record, _ in open_records_at(state, day)
            ]
            exposures = [public_exposure(state, record, day) for record in records]
            return {
                "day": day,
                "open_exposures": len(records),
                "overdue": sum(row["overdue"] for row in exposures),
                "exploited_open": sum(row["exploited"] for row in exposures),
                "risk": sum(risk_weight(state, row, day) for row in records),
            }
        if path == "/exposures":
            require_role(caller, "ops", "team")
            return self.exposure_list(state, caller, raw_query)
        match = re.fullmatch(r"/deployments/([^/]+)", path)
        if match:
            if caller.split(":", 1)[0] not in ("ops", "team"):
                fail(403, "forbidden", "This caller is not allowed to perform this operation.")
            deployment_id = match.group(1)
            deployment = self.require_deployment(state, caller, deployment_id)
            query = parse_qs(raw_query, keep_blank_values=True, strict_parsing=False)
            if query.keys() - {"as_of", "known"} or any(len(values) != 1 for values in query.values()):
                validation()
            as_of = parse_as_of(state, query.get("as_of", [None])[0])
            if "known" in query:
                if "as_of" not in query:
                    validation()
                known = parse_as_of(state, query["known"][0])
                if known is None or known < (as_of if as_of is not None else 0) or known > state["highest_day"]:
                    validation()
                state = state_as_known(state, known)
                as_of = parse_as_of(state, query["as_of"][0])
                deployment = state["deployments"][deployment_id]
            return {"deployment": deployment_view(state, deployment_id, as_of)}
        match = re.fullmatch(r"/advisories/([^/]+)", path)
        if match:
            require_role(caller, "ops")
            advisory_id = match.group(1)
            if not ID_RE.fullmatch(advisory_id) or advisory_id not in state["advisories"]:
                fail(404, "not_found", "The advisory was not found.")
            return {"advisory": state["advisories"][advisory_id]}
        fail(404, "not_found", "The requested resource was not found.")

    def exposure_list(self, state: dict, caller: str, raw_query: str) -> dict:
        query = parse_qs(raw_query, keep_blank_values=True, strict_parsing=False)
        if query.keys() - {"deployment_id", "limit", "after", "ecosystem", "as_of", "known"} or any(
            len(values) != 1 for values in query.values()
        ):
            validation()
        deployment_filter = query.get("deployment_id", [None])[0]
        if deployment_filter is not None:
            string_value(deployment_filter, pattern=ID_RE)
            self.require_deployment(state, caller, deployment_filter)
        ecosystem_filter = query.get("ecosystem", [None])[0]
        if ecosystem_filter is not None:
            ecosystem_value(ecosystem_filter)
        limit_text = query.get("limit", ["100"])[0]
        if not re.fullmatch(r"[0-9]+", limit_text):
            validation()
        limit = int(limit_text)
        if not 1 <= limit <= 500:
            validation()
        after = query.get("after", [None])[0]
        if after is not None:
            parts = after.split("/")
            if len(parts) != 2 or not all(ID_RE.fullmatch(part) for part in parts):
                validation()
        as_of = parse_as_of(state, query.get("as_of", [None])[0])
        if "known" in query:
            if "as_of" not in query:
                validation()
            known = parse_as_of(state, query["known"][0])
            if known is None or known < (as_of if as_of is not None else 0) or known > state["highest_day"]:
                validation()
            state = state_as_known(state, known)
            as_of = parse_as_of(state, query["as_of"][0])
        rows = []
        records = current_open_records(state) if as_of is None else [
            record for record, _ in open_records_at(state, as_of)
        ]
        day = state["highest_day"] if as_of is None else as_of
        for record in records:
            deployment = state["deployments"][record["deployment_id"]]
            if caller.startswith("team:") and deployment["team_id"] != caller[5:]:
                continue
            if deployment_filter is not None and record["deployment_id"] != deployment_filter:
                continue
            if ecosystem_filter is not None and record["ecosystem"] != ecosystem_filter:
                continue
            rows.append(public_exposure(state, record, day))
        rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
        if after is not None:
            rows = [row for row in rows if (row["deployment_id"], row["advisory_id"]) > tuple(parts)]
        return {"exposures": rows[:limit], "has_more": len(rows) > limit}

    def idempotent_mutation(self, state: dict, caller: str, path: str, body, day: int, route: dict):
        key = self.headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= 200:
            validation("A valid Idempotency-Key header is required.")
        scope = caller
        existing = state["idempotency"].get(scope, {}).get(key)
        if existing:
            if existing["path"] == path and existing["body"] == body:
                return existing["status"], existing["response"]
            fail(409, "idempotency_key_reuse", "The key was already used for a different request.")
        snapshot = copy.deepcopy(state)
        try:
            if route["kind"] == "scan" and day < state.get("history_floor", 0):
                fail(409, "stale_time", "The scan is too old.")
            if route["kind"] == "scan" and day < max(0, state["highest_day"] - 14):
                fail(409, "stale_time", "The scan is too old.")
            if route["kind"] != "scan" and day < state["highest_day"]:
                fail(409, "stale_time", "The request day is older than the latest accepted day.")
            result = self.apply_mutation(state, caller, body, day, route)
            status, value = result
            state["highest_day"] = max(state["highest_day"], day)
            state.setdefault("timeline", []).append({
                "kind": route["kind"],
                "day": day,
                "caller": caller,
                "path": path,
                "body": copy.deepcopy(body),
                "route": copy.deepcopy(route),
                "sequence": len(state["timeline"]),
            })
            projected = project_timeline(
                state,
                state["timeline"],
                state["highest_day"],
            )
            state["exposures"] = projected["exposures"]
            state["open_exposures"] = projected["open_exposures"]
        except ApiError as error:
            state.clear()
            state.update(snapshot)
            status, value = error.status, error.response()
        state["idempotency"].setdefault(scope, {})[key] = {
            "path": path,
            "body": body,
            "status": status,
            "response": value,
        }
        self.store.save()
        return status, value

    def apply_mutation(self, state: dict, caller: str, body, day: int, route: dict):
        kind = route["kind"]
        if kind == "release":
            ecosystem = body.get("ecosystem", "plain")
            package = body["package"]
            if any(
                row["ecosystem"] == ecosystem
                and row["package"] == package
                and versions_same(ecosystem, row["version"], body["version"])
                for row in state["releases"]
            ):
                fail(409, "already_released", "That package version has already been released.")
            release = {
                "ecosystem": ecosystem,
                "package": package,
                "version": body["version"],
                "day": day,
                "yanked_day": None,
                "requires": valid_requires(body.get("requires", []), ecosystem, package),
            }
            state["releases"].append(release)
            return 201, {
                "release": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": body["version"],
                    "day": day,
                    "requires": release["requires"],
                }
            }
        if kind == "advisory":
            advisory_id = body["advisory_id"]
            if advisory_id in state["advisories"]:
                fail(409, "already_exists", "That advisory already exists.")
            ecosystem = body.get("ecosystem", "plain")
            advisory = {
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": body["package"],
                "ranges": body["ranges"],
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
                "amended_day": None,
                "withdrawn_day": None,
                "revision_history": [{"day": day, "ranges": copy.deepcopy(body["ranges"]), "severity": body["severity"]}],
            }
            state["advisories"][advisory_id] = advisory
            refresh_exposures(
                state,
                day,
                package_filter=package_key(ecosystem, body["package"]),
            )
            return 201, {"advisory": advisory}
        if kind == "yank":
            ecosystem = body.get("ecosystem", "plain")
            package = body["package"]
            release = next(
                (
                    row
                    for row in state["releases"]
                    if row["ecosystem"] == ecosystem
                    and row["package"] == package
                    and versions_same(ecosystem, row["version"], body["version"])
                ),
                None,
            )
            if release is None:
                fail(409, "unknown_release", "The release was not found.")
            if release["yanked_day"] is not None:
                fail(409, "already_yanked", "The release is already yanked.")
            release["yanked_day"] = day
            return 200, {
                "yank": {
                    "ecosystem": ecosystem,
                    "package": package,
                    "version": release["version"],
                    "day": day,
                }
            }
        if kind == "freeze":
            deployment_id = body["deployment_id"]
            deployment = state["deployments"].get(deployment_id)
            if deployment is None or (
                caller.startswith("team:") and deployment["team_id"] != caller[5:]
            ):
                fail(404, "not_found", "The deployment was not found.")
            freeze = {
                "deployment_id": deployment_id,
                "from": body["from"],
                "until": body["until"],
                "day": day,
            }
            state["freezes"].append(freeze)
            return 201, {"freeze": freeze}
        if kind == "exploited":
            advisory = state["advisories"][route["advisory_id"]]
            if advisory.get("withdrawn_day") is not None:
                fail(409, "withdrawn", "That advisory has been withdrawn.")
            if advisory["exploited_day"] is not None:
                fail(409, "already_exploited", "That advisory is already flagged as exploited.")
            since = body.get("since", day)
            if since < advisory["published_day"]:
                fail(409, "before_publication", "The exploitation began before publication.")
            advisory["exploited_day"] = since
            return 200, {"advisory": advisory}
        if kind == "amendment":
            advisory = state["advisories"][route["advisory_id"]]
            if advisory.get("withdrawn_day") is not None:
                fail(409, "withdrawn", "That advisory has been withdrawn.")
            if "ranges" in body:
                valid_ranges(body["ranges"], advisory["ecosystem"])
                advisory["ranges"] = body["ranges"]
            if "severity" in body:
                advisory["severity"] = body["severity"]
            advisory["amended_day"] = day
            advisory.setdefault("revision_history", []).append({
                "day": day,
                "ranges": copy.deepcopy(advisory["ranges"]),
                "severity": advisory["severity"],
            })
            refresh_exposures(state, day, package_filter=package_key(advisory["ecosystem"], advisory["package"]))
            return 200, {"advisory": advisory}
        if kind == "withdrawal":
            advisory = state["advisories"][route["advisory_id"]]
            if advisory.get("withdrawn_day") is not None:
                fail(409, "withdrawn", "That advisory has already been withdrawn.")
            advisory["withdrawn_day"] = day
            refresh_exposures(state, day, package_filter=package_key(advisory["ecosystem"], advisory["package"]))
            return 200, {"advisory": advisory}
        if kind == "acceptance":
            deployment_id = body["deployment_id"]
            advisory_id = body["advisory_id"]
            if deployment_id not in state["deployments"]:
                fail(404, "not_found", "The deployment was not found.")
            if caller.startswith("team:") and state["deployments"][deployment_id]["team_id"] != caller[5:]:
                fail(404, "not_found", "The deployment was not found.")
            key = exposure_key(deployment_id, advisory_id)
            record = state["open_exposures"].get(key)
            if advisory_id not in state["advisories"] or record is None:
                fail(409, "not_exposed", "The deployment has no open exposure to that advisory.")
            acceptance = {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "from": day,
                "until": body["until"],
            }
            state["acceptances"].append(acceptance)
            return 201, {"acceptance": {
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "from": day,
                "until": body["until"],
            }}
        if kind == "scan":
            deployment_id = route["deployment_id"]
            deployment = state["deployments"][deployment_id]
            packages = {}
            for item in body["packages"]:
                ecosystem = item.get("ecosystem", "plain")
                identity = package_key(ecosystem, item["package"])
                if not any(
                    release["ecosystem"] == ecosystem
                    and release["package"] == item["package"]
                    and versions_same(ecosystem, release["version"], item["version"])
                    for release in state["releases"]
                ):
                    fail(409, "unknown_release", "The scan references a package version without a release.")
                packages[identity] = item["version"]
            deployment["scans"].append(
                {
                    "day": day,
                    "packages": [
                        {
                            "ecosystem": ecosystem,
                            "package": package,
                            "version": version,
                        }
                        for key, version in sorted(
                            packages.items(),
                            key=lambda item: split_package_key(item[0]),
                        )
                        for ecosystem, package in (split_package_key(key),)
                    ],
                }
            )
            # A late scan is a historical report. The deployment's current packages
            # remain the latest accepted scan, while as_of reads choose by scan day.
            latest_scan = max(deployment["scans"], key=lambda scan: scan["day"])
            deployment["packages"] = {
                package_key(item["ecosystem"], item["package"]): item["version"]
                for item in latest_scan["packages"]
            }
            deployment["last_scan_day"] = max(scan["day"] for scan in deployment["scans"])
            refresh_exposures(state, day, deployment_ids={deployment_id})
            if day < state["highest_day"]:
                for key, index in list(state["open_exposures"].items()):
                    record = state["exposures"][index]
                    if record["deployment_id"] != deployment_id:
                        continue
                    advisory = state["advisories"][record["advisory_id"]]
                    _, severity = advisory_state_at(advisory, day)
                    record["opened_day"] = min(record["opened_day"], day)
                    record["fix_by"] = fix_by(record["opened_day"], severity)
                    record["history"] = [{
                        "day": record["opened_day"],
                        "version": record["version"],
                        "via": record["via"],
                    }]
            return 200, {"deployment": deployment_view(state, deployment_id)}
        if kind == "change":
            deployment_id = route["deployment_id"]
            deployment = state["deployments"][deployment_id]
            if "criticality" in body:
                deployment["criticality"] = body["criticality"]
            if "windows" in body:
                deployment["windows"] = body["windows"]
            deployment["changes"].append({
                "day": day,
                "criticality": deployment["criticality"],
                "windows": deployment["windows"],
            })
            return 200, {"deployment": deployment_view(state, deployment_id)}
        if kind == "token":
            token = body["token"]
            if token in state["used_tokens"]:
                fail(409, "token_taken", "That token has already been held by a caller.")
            if "role" in body:
                role = body["role"]
                state[f"{role}_token"] = token
                caller_name = role
                response = {"role": role, "day": day}
            else:
                team_id = body["team_id"]
                if team_id not in state["teams"]:
                    fail(404, "not_found", "The team was not found.")
                state["teams"][team_id]["token"] = token
                caller_name = f"team:{team_id}"
                response = {"team_id": team_id, "day": day}
            state["used_tokens"].append(token)
            state["token_history"].append({"token": token, "caller": caller_name, "day": day})
            return 200, {"token": response}
        if kind == "plan":
            slots = integer_value(body["slots"], 0, 1000)
            plan_day = str(day)
            if plan_day in state["plans"]:
                fail(409, "already_planned", "A plan already exists for that day.")
            plan = {"day": day, "slots": slots, "upgrades": make_plan(state, day, slots)}
            state["plans"][plan_day] = plan
            return 201, {"plan": plan}
        fail(404, "not_found", "The requested resource was not found.")


def main():
    store = StateStore()
    ExposureHandler.store = store
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), ExposureHandler)
    server.daemon_threads = True
    print(f"Exposure stage 4 listening on port {port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
