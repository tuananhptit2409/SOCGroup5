"""Normalizer unit tests: timestamps, IPs, ports, required vs optional fields."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest

from ingestors import linux_auth, suricata, sysmon
from normalizer import linux_normalizer, suricata_normalizer, sysmon_normalizer
from normalizer.models import (SCHEMA_VERSION, NormalizationError, NormalizeContext, format_timestamp,
                               normalize_ip, normalize_port, parse_timestamp)

CTX = NormalizeContext(now=datetime(2026, 11, 13, 12, 0, tzinfo=timezone.utc), syslog_default_year=2026)
SCHEMA_KEYS = {"event_id", "schema_version", "timestamp_utc", "source_type", "hostname", "username", "src_ip",
               "dst_ip", "src_port", "dst_port", "protocol", "action", "severity", "message", "process_name",
               "process_path", "command_line", "parent_process", "url", "http_status", "user_agent",
               "raw_event"}


# ------------------------------------------------------------------ helpers
@pytest.mark.parametrize("value,expected", [
    ("2026-11-13T10:00:00Z", "2026-11-13T10:00:00Z"),
    ("2026-11-13T17:00:00+07:00", "2026-11-13T10:00:00Z"),
    ("2026-11-13T05:00:00-05:00", "2026-11-13T10:00:00Z"),
    ("2026-11-13T10:00:00.123456+0000", "2026-11-13T10:00:00.123456Z"),
    ("2026-11-13 10:00:00.123", "2026-11-13T10:00:00.123000Z"),
    ("2026-11-13T10:00:00.1234567Z", "2026-11-13T10:00:00.123456Z"),
    (1794564000, "2026-11-13T10:00:00Z"),
    (1794564000000, "2026-11-13T10:00:00Z"),
])
def test_parse_timestamp_to_utc(value, expected: str) -> None:
    assert format_timestamp(parse_timestamp(value)) == expected


@pytest.mark.parametrize("value", [None, "", "yesterday", "2026-13-45T00:00:00Z", "13/11/2026", True, [], {},
                                   "1800-01-01T00:00:00Z", "9999-01-01T00:00:00Z", 1e30])
def test_parse_timestamp_invalid(value) -> None:
    with pytest.raises(NormalizationError):
        parse_timestamp(value)


@pytest.mark.parametrize("value,expected", [
    ("192.168.1.100", "192.168.1.100"), (" 10.0.0.1 ", "10.0.0.1"), ("2001:DB8::1", "2001:db8::1"),
    (None, None), ("", None), ("-", None)])
def test_normalize_ip_valid_and_missing(value, expected) -> None:
    assert normalize_ip(value) == expected


@pytest.mark.parametrize("value", ["999.1.1.1", "1.2.3", "abc", "10.0.0.1/24", "10.0.0.1; DROP TABLE events", 12345,
                                   ["10.0.0.1"]])
def test_normalize_ip_invalid(value) -> None:
    with pytest.raises(NormalizationError) as err:
        normalize_ip(value)
    assert err.value.reason == "invalid_ip"


@pytest.mark.parametrize("value,expected", [(0, 0), (22, 22), ("443", 443), (65535, 65535), (None, None), ("", None)])
def test_normalize_port_valid(value, expected) -> None:
    assert normalize_port(value) == expected


@pytest.mark.parametrize("value", [-1, 65536, 99999, "abc", "22; --", 1.5, True, [22]])
def test_normalize_port_invalid(value) -> None:
    with pytest.raises(NormalizationError) as err:
        normalize_port(value)
    assert err.value.reason == "invalid_port"


# -------------------------------------------------------------------- linux
def _linux(line: str, ctx: NormalizeContext = CTX):
    return linux_normalizer.normalize(linux_auth.parse_line(line), line, "id1", ctx)


def test_linux_normalized_event_matches_schema() -> None:
    event = _linux("Nov 13 10:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 2222 ssh2")
    data = event.to_dict()
    assert set(data) == SCHEMA_KEYS
    assert data["schema_version"] == SCHEMA_VERSION and data["source_type"] == "linux_auth"
    assert data["timestamp_utc"] == "2026-11-13T10:00:01Z" and data["action"] == "failed_login"
    assert (data["hostname"], data["username"], data["src_ip"], data["src_port"]) == ("server", "root", "192.168.1.100", 2222)
    assert data["process_name"] == "sshd" and data["severity"] == 2 and data["message"] == "Failed SSH login"
    assert data["dst_ip"] is None and data["dst_port"] is None and data["command_line"] is None
    assert data["raw_event"]["raw"].startswith("Nov 13 10:00:01")


def test_linux_year_inferred_and_rolled_back_when_in_future() -> None:
    ctx = NormalizeContext(now=datetime(2026, 1, 5, tzinfo=timezone.utc))
    event = _linux("Dec 31 23:59:59 h sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2", ctx)
    assert event.timestamp_utc == "2025-12-31T23:59:59Z"
    event = _linux("Jan  4 00:00:00 h sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2", ctx)
    assert event.timestamp_utc == "2026-01-04T00:00:00Z"


def test_linux_syslog_timezone_offset_applied() -> None:
    ctx = NormalizeContext(now=CTX.now, syslog_default_year=2026, syslog_utc_offset_minutes=420)
    event = _linux("Nov 13 17:00:00 h sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2", ctx)
    assert event.timestamp_utc == "2026-11-13T10:00:00Z"


def test_linux_iso_timestamp_with_offset() -> None:
    event = _linux("2026-11-13T17:00:00+07:00 h sshd[1]: Accepted password for bob from 10.0.0.1 port 22 ssh2")
    assert event.timestamp_utc == "2026-11-13T10:00:00Z" and event.action == "successful_login"


@pytest.mark.parametrize("line,reason", [
    ("Nov 31 10:00:00 h sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2", "invalid_timestamp"),
    ("Nov 13 25:00:00 h sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2", "invalid_timestamp"),
    ("Foo 13 10:00:00 h sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2", "invalid_timestamp"),
    ("Nov 13 10:00:00 h sshd[1]: Failed password for root from 999.9.9.9 port 22 ssh2", "invalid_ip"),
    ("Nov 13 10:00:00 h sshd[1]: Failed password for root from 10.0.0.1 port 70000 ssh2", "invalid_port"),
])
def test_linux_invalid_values_are_rejected(line: str, reason: str) -> None:
    with pytest.raises(NormalizationError) as err:
        _linux(line)
    assert err.value.reason == reason


def test_linux_lockout_without_ip_keeps_null() -> None:
    event = _linux("Nov 13 10:00:00 h sshd[1]: pam_faillock(sshd:auth): Consecutive login failures for user "
                   "alice account temporarily locked")
    assert event.action == "account_lockout" and event.src_ip is None and event.username == "alice"


# ------------------------------------------------------------------ suricata
def _suri(obj: dict):
    line = json.dumps(obj)
    return suricata_normalizer.normalize(suricata.parse_line(line), line, "id2", CTX)


def test_suricata_alert_normalized() -> None:
    event = _suri({"timestamp": "2026-11-13T17:00:00.000000+0700", "event_type": "alert", "host": "sensor1",
                   "src_ip": "10.0.0.1", "src_port": 1234, "dest_ip": "10.0.0.2", "dest_port": 80, "proto": "tcp",
                   "alert": {"signature": "ET TEST sig", "severity": 1, "category": "Test"}})
    data = event.to_dict()
    assert set(data) == SCHEMA_KEYS and data["timestamp_utc"] == "2026-11-13T10:00:00Z"
    assert data["action"] == "ids_alert" and data["severity"] == 4 and data["message"] == "ET TEST sig"
    assert data["protocol"] == "TCP" and data["hostname"] == "sensor1"
    assert data["raw_event"]["alert"]["category"] == "Test"


@pytest.mark.parametrize("suricata_sev,expected", [(1, 4), (2, 3), (3, 2), (None, 2), ("high", 2), (9, 2)])
def test_suricata_severity_mapping(suricata_sev, expected: int) -> None:
    alert = {"signature": "x"}
    if suricata_sev is not None:
        alert["severity"] = suricata_sev
    assert _suri({"timestamp": "2026-11-13T10:00:00Z", "event_type": "alert", "alert": alert}).severity == expected


@pytest.mark.parametrize("kind,action", [("dns", "dns_query"), ("http", "http_request"), ("flow", "network_flow")])
def test_suricata_event_types_with_missing_optional_fields(kind: str, action: str) -> None:
    event = _suri({"timestamp": "2026-11-13T10:00:00Z", "event_type": kind})
    assert event.action == action and event.severity == 1
    assert event.src_ip is None and event.dst_port is None and event.protocol is None


@pytest.mark.parametrize("patch,reason", [
    ({"timestamp": None}, "missing_required_field"),
    ({"timestamp": "bad"}, "invalid_timestamp"),
    ({"src_ip": "300.1.1.1"}, "invalid_ip"),
    ({"dest_ip": 12345}, "invalid_ip"),
    ({"dest_port": 99999}, "invalid_port"),
    ({"src_port": "http"}, "invalid_port"),
    ({"proto": {"a": 1}}, "unexpected_field_type"),
])
def test_suricata_invalid_values_are_rejected(patch: dict, reason: str) -> None:
    obj = {"timestamp": "2026-11-13T10:00:00Z", "event_type": "flow", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2"}
    obj.update(patch)
    with pytest.raises(NormalizationError) as err:
        _suri(obj)
    assert err.value.reason == reason


# -------------------------------------------------------------------- sysmon
def _sysmon(obj: dict):
    line = json.dumps(obj)
    return sysmon_normalizer.normalize(sysmon.parse_line(line), line, "id3", CTX)


def test_sysmon_process_creation_normalized() -> None:
    event = _sysmon({"EventID": 1, "UtcTime": "2026-11-13 10:00:00.500", "Computer": "WS01", "User": "CORP\\bob",
                     "Image": "C:\\Users\\bob\\AppData\\Local\\Temp\\a.exe", "CommandLine": "a.exe -x",
                     "ParentImage": "C:\\Windows\\explorer.exe"})
    data = event.to_dict()
    assert set(data) == SCHEMA_KEYS and data["action"] == "process_creation"
    assert data["timestamp_utc"] == "2026-11-13T10:00:00.500000Z"
    assert data["process_name"] == "a.exe" and data["process_path"].endswith("\\Temp\\a.exe")
    assert data["command_line"] == "a.exe -x" and data["parent_process"] == "C:\\Windows\\explorer.exe"
    assert data["hostname"] == "WS01" and data["username"] == "CORP\\bob"


def test_sysmon_process_missing_optional_fields_stay_null() -> None:
    event = _sysmon({"EventID": 1, "UtcTime": "2026-11-13 10:00:00.000", "Image": "C:\\a.exe"})
    assert event.command_line is None and event.parent_process is None and event.hostname is None


def test_sysmon_network_and_file_events() -> None:
    net = _sysmon({"EventID": 3, "UtcTime": "2026-11-13 10:00:00.000", "Computer": "WS01", "Image": "C:\\b.exe",
                   "Protocol": "tcp", "SourceIp": "10.0.0.5", "SourcePort": "5000", "DestinationIp": "10.0.0.9",
                   "DestinationPort": 443})
    assert net.action == "network_connection" and (net.src_port, net.dst_port, net.protocol) == (5000, 443, "TCP")
    file_event = _sysmon({"EventID": 11, "UtcTime": "2026-11-13 10:00:00.000", "TargetFilename": "C:\\x.txt"})
    assert file_event.action == "file_create" and file_event.message == "File created: C:\\x.txt"


@pytest.mark.parametrize("obj,reason", [
    ({"EventID": 1, "UtcTime": "2026-11-13 10:00:00.000"}, "missing_required_field"),       # no Image
    ({"EventID": 1, "Image": "C:\\a.exe"}, "missing_required_field"),                        # no timestamp
    ({"EventID": 3, "UtcTime": "nope", "Image": "a"}, "invalid_timestamp"),
    ({"EventID": 3, "UtcTime": "2026-11-13 10:00:00.000", "SourceIp": "x.y.z"}, "invalid_ip"),
    ({"EventID": 3, "UtcTime": "2026-11-13 10:00:00.000", "DestinationPort": 70000}, "invalid_port"),
    ({"EventID": 1, "UtcTime": "2026-11-13 10:00:00.000", "Image": ["a"]}, "unexpected_field_type"),
])
def test_sysmon_invalid_records_are_rejected(obj: dict, reason: str) -> None:
    with pytest.raises(NormalizationError) as err:
        _sysmon(obj)
    assert err.value.reason == reason


def test_linux_sudo_command_normalized() -> None:
    event = _linux("Nov 13 10:05:00 web01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash")
    assert (event.action, event.username, event.process_name) == ("sudo_command", "alice", "sudo")
    assert event.command_line == "/bin/bash" and event.message == "sudo as root: /bin/bash" and event.severity == 1


def test_linux_sudo_failure_normalized() -> None:
    event = _linux("Nov 13 10:05:00 web01 sudo:    alice : 3 incorrect password attempts ; TTY=pts/0 ; "
                   "PWD=/home/alice ; USER=root ; COMMAND=/bin/bash")
    assert event.action == "sudo_auth_failure" and event.severity == 2 and event.command_line == "/bin/bash"



# --------------------------------------------------------------- web access log
def test_web_access_normalized_to_utc_with_http_fields() -> None:
    from ingestors import web_access
    from normalizer import web_normalizer
    line = '203.0.113.5 - - [16/Nov/2026:07:41:00 +0700] "GET /x?id=1 HTTP/1.1" 503 10 "-" "curl/8.0"'
    ctx = NormalizeContext(web_server_name="web01")
    event = web_normalizer.normalize(web_access.parse_line(line), line, "e" * 32, ctx)
    data = event.to_dict()
    assert set(data) == SCHEMA_KEYS and data["timestamp_utc"] == "2026-11-16T00:41:00Z"
    assert (event.action, event.src_ip, event.hostname, event.url, event.http_status, event.user_agent) == \
        ("web_request", "203.0.113.5", "web01", "/x?id=1", 503, "curl/8.0")
    assert event.severity == 2 and event.message == "GET /x?id=1 -> 503" and event.protocol == "HTTP"


@pytest.mark.parametrize("text", ["16/Foo/2026:07:41:00 +0700", "16/Nov/2026:07:41 +0700", "16/Nov/2026:07:41:00 0700",
                                  "31/Feb/2026:00:00:00 +0000", "16/Nov/1900:00:00:00 +0000",
                                  "13/Nov/2026:02:111111111111111150:05 +0000",      # found by the fuzzer
                                  "13/Nov/2333333333333333333333333833026:02:30:41 +0000"])
def test_web_access_bad_timestamps_rejected(text) -> None:
    from normalizer.web_normalizer import parse_access_time
    with pytest.raises(NormalizationError, match="invalid_timestamp"):
        parse_access_time(text)
