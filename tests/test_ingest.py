"""Parser unit tests (Linux auth, Suricata EVE, Sysmon) and the bounded line reader."""
from __future__ import annotations

import json

import pytest

from ingestors import linux_auth, suricata, sysmon
from ingestors.base import InputPathError, ParseError, iter_lines, resolve_input_path


# ----------------------------------------------------------------- linux auth
def test_linux_failed_password() -> None:
    rec = linux_auth.parse_line(
        "Nov 13 10:00:01 server sshd[1234]: Failed password for root from 192.168.1.100 port 2222 ssh2")
    assert rec["action"] == "failed_login"
    assert (rec["hostname"], rec["process"], rec["pid"]) == ("server", "sshd", "1234")
    assert (rec["username"], rec["src_ip"], rec["src_port"]) == ("root", "192.168.1.100", "2222")


def test_linux_failed_invalid_user() -> None:
    rec = linux_auth.parse_line(
        "Nov  3 01:02:03 host sshd[9]: Failed password for invalid user admin from 10.0.0.5 port 50000 ssh2")
    assert rec["action"] == "failed_login" and rec["username"] == "admin"


def test_linux_accepted() -> None:
    rec = linux_auth.parse_line(
        "Nov 13 10:00:01 server sshd[1]: Accepted publickey for deploy from 10.0.0.9 port 4000 ssh2: RSA SHA256:x")
    assert rec["action"] == "successful_login"
    assert (rec["username"], rec["src_ip"], rec["auth_method"]) == ("deploy", "10.0.0.9", "publickey")


def test_linux_lockout() -> None:
    rec = linux_auth.parse_line("Nov 13 10:00:01 server sshd[1]: pam_faillock(sshd:auth): Consecutive login "
                                "failures for user alice account temporarily locked")
    assert rec["action"] == "account_lockout" and rec["username"] == "alice"


def test_linux_iso_timestamp_header() -> None:
    rec = linux_auth.parse_line(
        "2026-11-13T10:00:01.123456+07:00 server sshd[1]: Failed password for root from 10.0.0.1 port 22 ssh2")
    assert rec["timestamp_raw"] == "2026-11-13T10:00:01.123456+07:00" and rec["action"] == "failed_login"


def test_linux_other_syslog_line_is_kept() -> None:
    rec = linux_auth.parse_line("Nov 13 10:00:01 server CRON[77]: pam_unix(cron:session): session opened")
    assert rec["action"] == "other" and rec["src_ip"] is None


def test_linux_invalid_user_line_not_counted_as_failed_login() -> None:
    rec = linux_auth.parse_line("Nov 13 10:00:01 server sshd[1]: Invalid user test from 10.0.0.1 port 2200")
    assert rec["action"] == "invalid_user"


def test_linux_username_cannot_spoof_source_ip() -> None:
    line = ("Nov 13 10:00:01 server sshd[1]: Failed password for invalid user x from 1.2.3.4 port 1 ssh2 "
            "from 203.0.113.9 port 4444 ssh2")
    rec = linux_auth.parse_line(line)
    assert rec["src_ip"] == "203.0.113.9" and rec["src_port"] == "4444"


@pytest.mark.parametrize("line", ["", "garbage", "{json: true}", "Nov 13 server sshd: no time"])
def test_linux_malformed(line: str) -> None:
    with pytest.raises(ParseError) as err:
        linux_auth.parse_line(line)
    assert err.value.reason == "malformed_syslog_line"


# ------------------------------------------------------------------- suricata
def _eve(**extra: object) -> str:
    base = {"timestamp": "2026-11-13T10:00:00.000000+0000", "event_type": "alert", "src_ip": "10.0.0.1",
            "src_port": 1234, "dest_ip": "10.0.0.2", "dest_port": 80, "proto": "TCP",
            "alert": {"signature": "ET TEST", "severity": 1, "category": "Test"}}
    base.update(extra)
    return json.dumps(base)


def test_suricata_alert_fields() -> None:
    rec = suricata.parse_line(_eve())
    assert rec["event_type"] == "alert" and rec["signature"] == "ET TEST"
    assert (rec["src_ip"], rec["dst_ip"], rec["src_port"], rec["dst_port"]) == ("10.0.0.1", "10.0.0.2", 1234, 80)
    assert rec["alert_severity"] == 1 and rec["category"] == "Test" and rec["protocol"] == "TCP"


@pytest.mark.parametrize("kind", ["dns", "http", "flow"])
def test_suricata_supported_types_without_alert_section(kind: str) -> None:
    rec = suricata.parse_line(json.dumps({"timestamp": "2026-11-13T10:00:00Z", "event_type": kind}))
    assert rec["event_type"] == kind and rec["signature"] is None and rec["src_ip"] is None


@pytest.mark.parametrize("line,reason", [
    ("{not json", "malformed_json"),
    ("[1, 2, 3]", "not_a_json_object"),
    ('"text"', "not_a_json_object"),
    (json.dumps({"timestamp": "x"}), "missing_required_field"),
    (json.dumps({"event_type": "stats"}), "unsupported_event_type"),
    (json.dumps({"event_type": "alert", "alert": "oops"}), "unexpected_field_type"),
    (json.dumps({"event_type": 5}), "missing_required_field"),
])
def test_suricata_rejects(line: str, reason: str) -> None:
    with pytest.raises(ParseError) as err:
        suricata.parse_line(line)
    assert err.value.reason == reason


def test_suricata_deeply_nested_json_is_rejected_not_crashing() -> None:
    with pytest.raises(ParseError):
        suricata.parse_line("[" * 100000 + "]" * 100000)


# --------------------------------------------------------------------- sysmon
def test_sysmon_process_creation_flat() -> None:
    rec = sysmon.parse_line(json.dumps({
        "EventID": 1, "UtcTime": "2026-11-13 10:00:00.123", "Computer": "WS01", "User": "CORP\\bob",
        "Image": "C:\\Temp\\a.exe", "CommandLine": "a.exe -x", "ParentImage": "C:\\Windows\\explorer.exe"}))
    assert rec["event_id"] == 1 and rec["computer"] == "WS01" and rec["user"] == "CORP\\bob"
    assert rec["image"] == "C:\\Temp\\a.exe" and rec["command_line"] == "a.exe -x"
    assert rec["parent_image"] == "C:\\Windows\\explorer.exe"


def test_sysmon_network_connection_nested_event_data() -> None:
    rec = sysmon.parse_line(json.dumps({"EventID": "3", "Computer": "WS01", "EventData": {
        "UtcTime": "2026-11-13 10:00:00.123", "Image": "C:\\b.exe", "SourceIp": "10.0.0.5",
        "SourcePort": 5000, "DestinationIp": "10.0.0.9", "DestinationPort": 443, "Initiated": True}}))
    assert rec["event_id"] == 3 and rec["src_ip"] == "10.0.0.5" and rec["dst_port"] == 443
    assert rec["initiated"] is True


def test_sysmon_winlogbeat_layout() -> None:
    rec = sysmon.parse_line(json.dumps({"@timestamp": "2026-11-13T10:00:00.000Z", "winlog": {
        "event_id": 11, "computer_name": "WS02", "event_data": {"Image": "C:\\c.exe",
                                                                "TargetFilename": "C:\\x.txt"}}}))
    assert rec["event_id"] == 11 and rec["computer"] == "WS02" and rec["target_filename"] == "C:\\x.txt"
    assert rec["timestamp_raw"] == "2026-11-13T10:00:00.000Z"


def test_sysmon_xml_style_layout() -> None:
    rec = sysmon.parse_line(json.dumps({"Event": {
        "System": {"EventID": {"#text": "1"}, "Computer": "WS03", "TimeCreated": {"@SystemTime": "2026-11-13T10:00:00Z"}},
        "EventData": {"Data": [{"@Name": "Image", "#text": "C:\\d.exe"}]}}}))
    assert rec["event_id"] == 1 and rec["computer"] == "WS03" and rec["image"] == "C:\\d.exe"


@pytest.mark.parametrize("line,reason", [
    ("{", "malformed_json"),
    ("123", "not_a_json_object"),
    (json.dumps({"Computer": "x"}), "missing_required_field"),
    (json.dumps({"EventID": "abc"}), "unexpected_field_type"),
    (json.dumps({"EventID": True}), "unexpected_field_type"),
    (json.dumps({"EventID": 5}), "unsupported_event_type"),
    (json.dumps({"EventID": 1, "EventData": "oops"}), "unexpected_field_type"),
])
def test_sysmon_rejects(line: str, reason: str) -> None:
    with pytest.raises(ParseError) as err:
        sysmon.parse_line(line)
    assert err.value.reason == reason


def test_sysmon_connection_initiated_helper() -> None:
    assert sysmon.connection_initiated(json.dumps({"EventID": 3, "Initiated": False})) is False
    assert sysmon.connection_initiated(json.dumps({"EventID": 3, "Initiated": "true"})) is True
    assert sysmon.connection_initiated(json.dumps({"EventID": 3})) is None
    assert sysmon.connection_initiated("not json") is None


# ---------------------------------------------------------------- line reader
def test_iter_lines_handles_crlf_bom_and_no_trailing_newline(tmp_path) -> None:
    path = tmp_path / "f.log"
    path.write_bytes(b"\xef\xbb\xbfline1\r\nline2\n\nline4")
    records = list(iter_lines(path, 1000))
    assert [r.text for r in records] == ["line1", "line2", "", "line4"]
    assert [r.line_no for r in records] == [1, 2, 3, 4]


def test_iter_lines_oversized_line_is_flagged_and_reader_continues(tmp_path) -> None:
    path = tmp_path / "f.log"
    path.write_bytes(b"ok1\n" + b"A" * 500_000 + b"\nok2\n" + b"B" * 100 + b"\n" + b"C" * 101 + b"\nend")
    records = list(iter_lines(path, 100))
    assert [(r.text[:3], r.too_long) for r in records] == [
        ("ok1", False), ("AAA", True), ("ok2", False), ("BBB", False), ("CCC", True), ("end", False)]
    assert len(records[1].text) <= 4096


def test_iter_lines_invalid_utf8_does_not_crash(tmp_path) -> None:
    path = tmp_path / "f.log"
    path.write_bytes(b"\xff\xfe bad bytes\nnext\n")
    assert [r.text for r in iter_lines(path, 1000)][1] == "next"


def test_iter_lines_empty_file(tmp_path) -> None:
    path = tmp_path / "empty.log"
    path.write_bytes(b"")
    assert list(iter_lines(path, 1000)) == []


# ------------------------------------------------------------- path validation
def test_resolve_input_path_accepts_file_inside_allowed_dir(tmp_path) -> None:
    allowed = tmp_path / "in"
    allowed.mkdir()
    target = allowed / "a.log"
    target.write_text("x")
    assert resolve_input_path(target, [allowed]) == target.resolve()


@pytest.mark.parametrize("name", ["../secret.txt", "sub/../../secret.txt"])
def test_resolve_input_path_rejects_traversal(tmp_path, name: str) -> None:
    allowed = tmp_path / "in"
    (allowed / "sub").mkdir(parents=True)
    (tmp_path / "secret.txt").write_text("secret")
    with pytest.raises(InputPathError, match="outside"):
        resolve_input_path(allowed / name, [allowed])


def test_resolve_input_path_rejects_absolute_outside_and_missing(tmp_path) -> None:
    allowed = tmp_path / "in"
    allowed.mkdir()
    outside = tmp_path / "other.log"
    outside.write_text("x")
    with pytest.raises(InputPathError, match="outside"):
        resolve_input_path(outside, [allowed])
    with pytest.raises(InputPathError, match="not found"):
        resolve_input_path(allowed / "missing.log", [allowed])
    with pytest.raises(InputPathError, match="not found"):
        resolve_input_path(allowed, [allowed])  # a directory is not a file


def test_resolve_input_path_rejects_symlink_escape_and_null_byte(tmp_path) -> None:
    allowed = tmp_path / "in"
    allowed.mkdir()
    secret = tmp_path / "secret.txt"
    secret.write_text("secret")
    link = allowed / "link.log"
    try:
        link.symlink_to(secret)
    except (OSError, NotImplementedError):
        pytest.skip("symlinks not available")
    with pytest.raises(InputPathError):
        resolve_input_path(link, [allowed])
    with pytest.raises(InputPathError):
        resolve_input_path("bad\x00name.log", [allowed])


# ------------------------------------------------------------ sudo / PAM (auth.log)
@pytest.mark.parametrize("line,action,user,target,command", [
    ("Nov 13 10:05:00 web01 sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/bash",
     "sudo_command", "alice", "root", "/bin/bash"),
    ("Nov 13 10:05:00 web01 sudo:      bob : PWD=/srv ; USER=www-data ; COMMAND=/usr/bin/systemctl restart nginx",
     "sudo_command", "bob", "www-data", "/usr/bin/systemctl restart nginx"),
    ("Nov 13 10:05:00 web01 sudo:    alice : 3 incorrect password attempts ; TTY=pts/0 ; PWD=/home/alice ; "
     "USER=root ; COMMAND=/bin/cat /etc/shadow", "sudo_auth_failure", "alice", "root", "/bin/cat /etc/shadow"),
    ("Nov 13 10:05:00 web01 sudo: pam_unix(sudo:auth): authentication failure; logname=alice uid=1000 euid=0 "
     "tty=/dev/pts/0 ruser=alice rhost=  user=alice", "sudo_auth_failure", "alice", None, None),
])
def test_linux_sudo_lines(line: str, action: str, user: str, target, command) -> None:
    rec = linux_auth.parse_line(line)
    assert (rec["action"], rec["username"], rec["sudo_target_user"], rec["sudo_command"]) == (action, user, target, command)


def test_linux_pam_failure_is_not_a_failed_ssh_login() -> None:
    rec = linux_auth.parse_line("Nov 13 10:05:00 web01 sshd[9]: pam_unix(sshd:auth): authentication failure; "
                                "logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.5  user=root")
    assert (rec["action"], rec["username"], rec["src_ip"]) == ("auth_failure", "root", "203.0.113.5")



# --------------------------------------------------------------- web access log
from ingestors import web_access  # noqa: E402


def test_web_access_combined_line() -> None:
    line = ('203.0.113.5 - - [16/Nov/2026:07:41:00 +0700] "GET /item.php?id=1%27 HTTP/1.1" 404 512 '
            '"http://example.com/" "sqlmap/1.8"')
    fields = web_access.parse_line(line)
    assert (fields["client_ip"], fields["method"], fields["url"], fields["status"]) == \
        ("203.0.113.5", "GET", "/item.php?id=1%27", "404")
    assert fields["user_agent"] == "sqlmap/1.8" and fields["referer"] == "http://example.com/"
    assert fields["timestamp_raw"] == "16/Nov/2026:07:41:00 +0700" and fields["remote_user"] is None


def test_web_access_common_format_extra_fields_and_escapes() -> None:
    common = web_access.parse_line('10.0.0.5 - bob [16/Nov/2026:07:41:00 +0000] "POST /api HTTP/1.1" 200 -')
    assert common["remote_user"] == "bob" and common["size"] is None and common["user_agent"] is None
    extra = web_access.parse_line('1.2.3.4 - - [16/Nov/2026:07:41:00 +0000] "GET /a\\"b HTTP/1.1" 200 1 '
                                  '"-" "x\\x22y" 0.002 0.001')            # nginx request_time appended
    assert extra["url"] == '/a"b' and extra["user_agent"] == 'x"y'


def test_web_access_garbage_request_is_kept_and_bad_lines_rejected() -> None:
    junk = web_access.parse_line('198.51.100.1 - - [16/Nov/2026:07:41:00 +0000] "\\x16\\x03\\x01" 400 157 "-" "-"')
    assert junk["method"] is None and junk["url"] == "\\x16\\x03\\x01" and junk["status"] == "400"
    for bad in ["garbage", '1.2.3.4 - - [16/Nov/2026:07:41:00 +0000] "GET / HTTP/1.1" abc 1',
                '1.2.3.4 - - 16/Nov/2026 "GET / HTTP/1.1" 200 1']:
        with pytest.raises(ParseError, match="malformed_access_log_line"):
            web_access.parse_line(bad)
