from datetime import datetime, timezone

from minisiem.parsers import parse_line
from minisiem.parsers.windows import normalize_windows

UTC = timezone.utc
NOW = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)


def one(line, kind="syslog", host=None):
    events = parse_line(line, kind, UTC, host, now=NOW)
    assert len(events) == 1
    return events[0]


def test_sshd_failed_password_rfc3164():
    ev = one("Oct 21 14:00:03 srv01 sshd[2210]: Failed password for invalid user admin "
             "from 203.0.113.50 port 40110 ssh2")
    assert ev["@timestamp"] == datetime(2026, 10, 21, 14, 0, 3, tzinfo=UTC)
    assert ev["host.name"] == "srv01"
    assert ev["event.category"] == "authentication"
    assert ev["event.outcome"] == "failure"
    assert ev["user.name"] == "admin"
    assert ev["source.ip"] == "203.0.113.50"
    assert ev["source.port"] == 40110


def test_syslog_year_rollover():
    ev = parse_line("Dec 31 23:59:00 h app: x", "syslog", UTC,
                    now=datetime(2027, 1, 1, 0, 5, tzinfo=UTC))[0]
    assert ev["@timestamp"].year == 2026


def test_message_repeated_counts():
    ev = one("Oct 21 14:00:09 srv01 sshd[2212]: message repeated 2 times: "
             "[ Failed password for root from 203.0.113.50 port 40112 ssh2]")
    assert ev["event.count"] == 2
    assert ev["user.name"] == "root"


def test_iso_syslog_useradd_and_usermod():
    ev = one("2026-10-22T03:15:02.010223+02:00 nas01 useradd[902]: new user: name=backup2, "
             "UID=1005, GID=1005, home=/home/backup2, shell=/bin/bash")
    assert ev["event.action"] == "user_created"
    assert ev["user.target.name"] == "backup2"
    assert ev["@timestamp"].utcoffset().total_seconds() == 7200
    ev = one("2026-10-22T03:15:30+02:00 nas01 usermod[910]: add 'backup2' to group 'sudo'")
    assert (ev["event.action"], ev["group.name"]) == ("group_member_added", "sudo")
    # la línea "shadow group" no debe contar como otra alta en el grupo
    ev = one("2026-10-22T03:15:30+02:00 nas01 usermod[910]: add 'backup2' to shadow group 'sudo'")
    assert ev["event.action"] is None


def test_rfc5424():
    ev = one('<38>1 2026-10-21T10:00:00Z srv02 sshd 77 - - Accepted publickey for bob '
             'from 10.0.0.5 port 2222 ssh2')
    assert ev["host.name"] == "srv02"
    assert ev["event.outcome"] == "success"
    assert ev["user.name"] == "bob"


def test_sudo_failure():
    ev = one("Oct 21 16:30:00 srv01 sudo:     pepe : user NOT in sudoers ; TTY=pts/1 ; "
             "PWD=/home/pepe ; USER=root ; COMMAND=/bin/bash")
    assert ev["event.action"] == "sudo"
    assert ev["event.outcome"] == "failure"
    assert ev["user.name"] == "pepe"


def test_unknown_line_is_kept():
    ev = one("esto no es syslog", host="10.0.0.9")
    assert ev["host.name"] == "10.0.0.9"
    assert ev["log.original"] == "esto no es syslog"


def test_nginx_combined():
    ev = one('1.2.3.4 - - [21/Oct/2026:11:31:02 +0200] "GET /p?id=1%27%20UNION%20SELECT HTTP/1.1" '
             '500 12 "-" "sqlmap/1.8"', "nginx", host="web01")
    assert ev["http.response.status_code"] == 500
    assert ev["url.path"] == "/p"
    assert "' UNION SELECT" in ev["url.decoded"]
    assert ev["event.outcome"] == "failure"
    assert ev["@timestamp"] == datetime(2026, 10, 21, 9, 31, 2, tzinfo=UTC)


def test_nginx_via_syslog():
    ev = one('<190>Oct 21 11:00:00 web02 nginx: 5.6.7.8 - - [21/Oct/2026:11:00:00 +0000] '
             '"GET / HTTP/1.1" 200 5 "-" "curl/8"')
    assert ev["log.product"] == "nginx"
    assert ev["host.name"] == "web02"
    assert ev["source.ip"] == "5.6.7.8"


def test_windows_json_from_agent():
    ev = one('{"EventID": 4625, "TimeCreated": "2026-10-21T10:00:00.1234567Z", '
             '"Computer": "PC1", "Channel": "Security", "TargetUserName": "admin", '
             '"IpAddress": "192.168.1.66", "LogonType": "3"}', host="192.168.1.30")
    assert ev["log.product"] == "windows"
    assert ev["host.name"] == "PC1"
    assert (ev["event.action"], ev["event.outcome"]) == ("logon", "failure")
    assert ev["LogonType"] == 3
    assert ev["source.ip"] == "192.168.1.66"


def test_windows_group_add_member_dn():
    ev = normalize_windows({"EventID": 4728, "TimeCreated": "2026-10-21T10:00:00Z",
                            "Computer": "DC1", "MemberName": "CN=Eva Ruiz,OU=IT,DC=casa,DC=lan",
                            "TargetUserName": "Domain Admins", "SubjectUserName": "admin"}, UTC)
    assert ev["user.target.name"] == "Eva Ruiz"
    assert ev["group.name"] == "Domain Admins"


def test_winlogbeat_shape():
    ev = normalize_windows({"@timestamp": "2026-10-21T10:00:00Z",
                            "winlog": {"event_id": 4720, "computer_name": "PC2",
                                       "channel": "Security",
                                       "event_data": {"TargetUserName": "x", "SubjectUserName": "y"}}},
                           UTC)
    assert ev["event.action"] == "user_created"
    assert ev["host.name"] == "PC2"
    assert ev["user.target.name"] == "x"
