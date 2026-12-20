#!/usr/bin/env python3
"""Exposure stage 1 HTTP service."""

from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit


VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\Z")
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


def version_value(value) -> tuple[int, int, int]:
    if not isinstance(value, str):
        validation("A version must be MAJOR.MINOR.PATCH.")
    match = VERSION_RE.fullmatch(value)
    if not match:
        validation("A version must be MAJOR.MINOR.PATCH.")
    return tuple(int(part) for part in match.groups())


def valid_ranges(value) -> list[dict]:
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        validation()
    result = []
    for row in value:
        require_object(row, {"introduced", "fixed"})
        introduced = row["introduced"]
        fixed = row["fixed"]
        if introduced is not None:
            version_value(introduced)
        if fixed is not None:
            version_value(fixed)
        if introduced is not None and fixed is not None and version_value(introduced) >= version_value(fixed):
            validation()
        result.append({"introduced": introduced, "fixed": fixed})
    return result


def version_in_ranges(version: str, ranges: list[dict]) -> bool:
    parsed = version_value(version)
    for row in ranges:
        introduced = row["introduced"]
        fixed = row["fixed"]
        if (introduced is None or parsed >= version_value(introduced)) and (
            fixed is None or parsed < version_value(fixed)
        ):
            return True
    return False


def valid_windows(value) -> list[int]:
    if not isinstance(value, list) or not value:
        validation()
    windows = [integer_value(day, 0, 6) for day in value]
    if len(set(windows)) != len(windows):
        validation()
    return windows


def canonical(value) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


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
        "highest_day": 0,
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
        return {"format": "exposure-stage-1", "state": self.state, "signature": signature}

    def import_document(self, document) -> None:
        require_object(document, {"format", "state", "signature"})
        if document["format"] != "exposure-stage-1" or not isinstance(document["state"], dict):
            validation("The import document is not a valid service export.")
        expected = hmac.new(
            self.secret.encode(), canonical(document["state"]).encode(), hashlib.sha256
        ).hexdigest()
        if not isinstance(document["signature"], str) or not hmac.compare_digest(
            document["signature"], expected
        ):
            validation("The import document is not a valid service export.")
        required = set(empty_state())
        if document["state"].keys() != required:
            validation("The import document is not a valid service export.")
        self.state = document["state"]
        self.save()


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


def deployment_view(state: dict, deployment_id: str) -> dict:
    deployment = state["deployments"][deployment_id]
    packages = [
        {"package": package, "version": version}
        for package, version in sorted(deployment["packages"].items())
    ]
    return {
        "deployment_id": deployment_id,
        "team_id": deployment["team_id"],
        "criticality": deployment["criticality"],
        "windows": deployment["windows"],
        "packages": packages,
        "last_scan_day": deployment["last_scan_day"],
    }


def exposure_key(deployment_id: str, advisory_id: str) -> str:
    return f"{deployment_id}\x1f{advisory_id}"


def fix_by(opened_day: int, severity: int) -> int:
    duration = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
    return opened_day + duration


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
        for package, version in deployment["packages"].items():
            if package_filter is not None and package != package_filter:
                continue
            for advisory_id, advisory in state["advisories"].items():
                if advisory["package"] == package and version_in_ranges(version, advisory["ranges"]):
                    eligible[exposure_key(deployment_id, advisory_id)] = (
                        deployment_id,
                        advisory_id,
                        package,
                        version,
                    )
    for key, index in list(state["open_exposures"].items()):
        record = state["exposures"][index]
        in_scope = (deployment_ids is None or record["deployment_id"] in deployment_ids) and (
            package_filter is None or record["package"] == package_filter
        )
        if in_scope and key not in eligible:
            state["open_exposures"].pop(key)
            record["open"] = False
            record["closed_day"] = day
    for key, (deployment_id, advisory_id, package, version) in eligible.items():
        if key in state["open_exposures"]:
            state["exposures"][state["open_exposures"][key]]["version"] = version
            continue
        advisory = state["advisories"][advisory_id]
        record = {
            "deployment_id": deployment_id,
            "advisory_id": advisory_id,
            "package": package,
            "version": version,
            "opened_day": day,
            "fix_by": fix_by(day, advisory["severity"]),
            "open": True,
            "closed_day": None,
        }
        state["open_exposures"][key] = len(state["exposures"])
        state["exposures"].append(record)


def public_exposure(state: dict, record: dict) -> dict:
    advisory = state["advisories"][record["advisory_id"]]
    return {
        "deployment_id": record["deployment_id"],
        "advisory_id": record["advisory_id"],
        "package": record["package"],
        "version": record["version"],
        "opened_day": record["opened_day"],
        "fix_by": record["fix_by"],
        "exploited": advisory["exploited_day"] is not None,
        "overdue": state["highest_day"] > record["fix_by"],
    }


def risk_weight(state: dict, record: dict, day: int) -> int:
    deployment = state["deployments"][record["deployment_id"]]
    advisory = state["advisories"][record["advisory_id"]]
    multiplier = 10 if advisory["exploited_day"] is not None and advisory["exploited_day"] <= day else 1
    if day > record["fix_by"]:
        multiplier *= 5
    return deployment["criticality"] * advisory["severity"] * multiplier


def current_open_records(state: dict) -> list[dict]:
    return [state["exposures"][index] for index in state["open_exposures"].values()]


def make_plan(state: dict, day: int, slots: int) -> list[dict]:
    candidates = {}
    releases = {}
    for release in state["releases"]:
        releases.setdefault(release["package"], []).append(release["version"])
    for record in current_open_records(state):
        deployment_id = record["deployment_id"]
        deployment = state["deployments"][deployment_id]
        if day % 7 not in deployment["windows"]:
            continue
        package = record["package"]
        running = deployment["packages"].get(package)
        if running is None:
            continue
        advisory = state["advisories"][record["advisory_id"]]
        targets = sorted(
            {
                target
                for target in releases.get(package, [])
                if version_value(target) > version_value(running)
                and not version_in_ranges(target, advisory["ranges"])
            },
            key=version_value,
        )
        if not targets:
            continue
        pair = (deployment_id, package)
        candidate = {
            "deployment_id": deployment_id,
            "package": package,
            "version": targets[0],
        }
        rank = (
            -risk_weight(state, record, day),
            deployment_id,
            record["advisory_id"],
            package,
        )
        previous = candidates.get(pair)
        if previous is None or rank < previous["rank"]:
            candidates[pair] = {"upgrade": candidate, "rank": rank}
    ordered = sorted(candidates.values(), key=lambda item: item["rank"])
    return [item["upgrade"] for item in ordered[:slots]]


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
        deployments[deployment_id] = {
            "team_id": team_id,
            "criticality": integer_value(row["criticality"], 1, 5),
            "windows": valid_windows(row["windows"]),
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
    return state


def validate_body(path: str, body) -> tuple[str, int]:
    if path == "/releases":
        require_object(body, {"package", "version", "day"})
        string_value(body["package"], pattern=PACKAGE_RE)
        version_value(body["version"])
        return body["package"], integer_value(body["day"], 0)
    if path == "/advisories":
        require_object(body, {"advisory_id", "package", "ranges", "severity", "likelihood", "day"})
        string_value(body["advisory_id"], pattern=ID_RE)
        string_value(body["package"], pattern=PACKAGE_RE)
        valid_ranges(body["ranges"])
        integer_value(body["severity"], 0, 100)
        integer_value(body["likelihood"], 0, 1000)
        return "advisory", integer_value(body["day"], 0)
    if path.endswith("/exploited"):
        require_object(body, {"day"})
        return "exploited", integer_value(body["day"], 0)
    if path.endswith("/scans"):
        require_object(body, {"day", "packages"})
        day = integer_value(body["day"], 0)
        if not isinstance(body["packages"], list):
            validation()
        seen = set()
        for item in body["packages"]:
            require_object(item, {"package", "version"})
            package = string_value(item["package"], pattern=PACKAGE_RE)
            version_value(item["version"])
            if package in seen:
                validation()
            seen.add(package)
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
    server_version = "ExposureStage1/1.0"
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
        if path == "/tokens":
            return {"role": "ops", "kind": "token"}
        if path == "/plans":
            return {"role": "ops", "kind": "plan"}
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
            records = current_open_records(state)
            return {
                "day": state["highest_day"],
                "open_exposures": len(records),
                "overdue": sum(state["highest_day"] > row["fix_by"] for row in records),
                "exploited_open": sum(
                    state["advisories"][row["advisory_id"]]["exploited_day"] is not None
                    for row in records
                ),
                "risk": sum(risk_weight(state, row, state["highest_day"]) for row in records),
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
            return {"deployment": deployment_view(state, deployment_id)}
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
        if query.keys() - {"deployment_id", "limit", "after"} or any(
            len(values) != 1 for values in query.values()
        ):
            validation()
        deployment_filter = query.get("deployment_id", [None])[0]
        if deployment_filter is not None:
            string_value(deployment_filter, pattern=ID_RE)
            self.require_deployment(state, caller, deployment_filter)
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
        rows = []
        for record in current_open_records(state):
            deployment = state["deployments"][record["deployment_id"]]
            if caller.startswith("team:") and deployment["team_id"] != caller[5:]:
                continue
            if deployment_filter is not None and record["deployment_id"] != deployment_filter:
                continue
            rows.append(public_exposure(state, record))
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
            if day < state["highest_day"]:
                fail(409, "stale_time", "The request day is older than the latest accepted day.")
            result = self.apply_mutation(state, caller, body, day, route)
            status, value = result
            state["highest_day"] = max(state["highest_day"], day)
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
            package = body["package"]
            if any(row["package"] == package and row["version"] == body["version"] for row in state["releases"]):
                fail(409, "already_released", "That package version has already been released.")
            release = {"package": package, "version": body["version"], "day": day}
            state["releases"].append(release)
            return 201, {"release": release}
        if kind == "advisory":
            advisory_id = body["advisory_id"]
            if advisory_id in state["advisories"]:
                fail(409, "already_exists", "That advisory already exists.")
            advisory = {
                "advisory_id": advisory_id,
                "package": body["package"],
                "ranges": body["ranges"],
                "severity": body["severity"],
                "likelihood": body["likelihood"],
                "published_day": day,
                "exploited_day": None,
            }
            state["advisories"][advisory_id] = advisory
            refresh_exposures(state, day, package_filter=body["package"])
            return 201, {"advisory": advisory}
        if kind == "exploited":
            advisory = state["advisories"][route["advisory_id"]]
            if advisory["exploited_day"] is not None:
                fail(409, "already_exploited", "That advisory is already flagged as exploited.")
            advisory["exploited_day"] = day
            return 200, {"advisory": advisory}
        if kind == "scan":
            deployment_id = route["deployment_id"]
            deployment = state["deployments"][deployment_id]
            packages = {}
            for item in body["packages"]:
                if not any(
                    release["package"] == item["package"] and release["version"] == item["version"]
                    for release in state["releases"]
                ):
                    fail(409, "unknown_release", "The scan references a package version without a release.")
                packages[item["package"]] = item["version"]
            deployment["packages"] = packages
            deployment["last_scan_day"] = day
            deployment["scans"].append(
                {"day": day, "packages": [{"package": p, "version": v} for p, v in sorted(packages.items())]}
            )
            refresh_exposures(state, day, deployment_ids={deployment_id})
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
    print(f"Exposure stage 1 listening on port {port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
