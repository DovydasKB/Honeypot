import hmac
import json
import os
import re
import secrets
import shutil

from flask import (
    Flask,
    abort,
    redirect,
    render_template,
    request,
    send_from_directory,
    session,
    url_for,
)

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)
DB_PATH = "/app/db/sessions"
SOURCE_SESSION_PATH = "/app/source_logs/sessions"
PROXY_LOG_PATH = "/app/source_logs/ips.jsonl"
MAX_VISIBLE_EVIDENCE = 5
SESSION_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]+$")
SESSION_FILES = (
    "archive.log",
    "commands.log",
    "connection.json",
    "errors.log",
    "files.log",
    "files.sqsh",
    "input.bin",
    "session_end.txt",
    "terminal.log",
    "timing.log",
    "triggers.log",
)
MITRE_RULES = (
    (
        "T1003.008",
        "OS Credential Dumping: /etc/passwd and /etc/shadow",
        (re.compile(r"/etc/shadow\b", re.IGNORECASE),),
        (re.compile(r"/etc/shadow\b", re.IGNORECASE),),
    ),
    (
        "T1016",
        "System Network Configuration Discovery",
        (
            re.compile(
                r"\bifconfig\b|\bip\s+(?:addr(?:ess)?|route|link)\b|"
                r"\broute\s+(?:-n|show)\b|\barp\s+-a\b|\bnslookup\b",
                re.IGNORECASE,
            ),
        ),
        (re.compile(r"/etc/(?:hosts|resolv\.conf)\b", re.IGNORECASE),),
    ),
    (
        "T1018",
        "Remote System Discovery",
        (
            re.compile(
                r"\b(?:ping6?|fping|arp-scan)\b|\bip\s+neigh(?:bor)?\b",
                re.IGNORECASE,
            ),
        ),
        (),
    ),
    (
        "T1033",
        "System Owner/User Discovery",
        (re.compile(r"\b(?:whoami|id|who|w|users|logname)\b", re.IGNORECASE),),
        (),
    ),
    (
        "T1046",
        "Network Service Discovery",
        (re.compile(r"\bnmap\b", re.IGNORECASE),),
        (),
    ),
    (
        "T1049",
        "System Network Connections Discovery",
        (
            re.compile(
                r"\b(?:ss|netstat)\b|\blsof\s+-i(?:\b|$)", re.IGNORECASE
            ),
        ),
        (),
    ),
    (
        "T1057",
        "Process Discovery",
        (re.compile(r"\b(?:ps|pgrep|pidof|top|htop)\b", re.IGNORECASE),),
        (),
    ),
    (
        "T1059.004",
        "Command and Scripting Interpreter: Unix Shell",
        (re.compile(r"\S"),),
        (),
    ),
    (
        "T1053.003",
        "Scheduled Task/Job: Cron",
        (
            re.compile(
                r"\bcrontab\b|/etc/cron\.(?:d|daily|hourly|weekly|monthly)\b|"
                r"/var/spool/cron\b",
                re.IGNORECASE,
            ),
        ),
        (
            re.compile(
                r"/etc/cron\.(?:d|daily|hourly|weekly|monthly)\b|"
                r"/var/spool/cron\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "T1037.004",
        "Boot or Logon Initialization Scripts: RC Scripts",
        (
            re.compile(
                r"\b(?:update-rc\.d|rc-update)\b|/etc/rc\.local\b|"
                r"/etc/init\.d/[^/\s;]+",
                re.IGNORECASE,
            ),
        ),
        (
            re.compile(
                r"/etc/rc\.local\b|/etc/init\.d/[^/\s]+",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "T1070.003",
        "Indicator Removal: Clear Command History",
        (
            re.compile(
                r"\bhistory\s+-c\b|\bunset\s+HISTFILE\b|"
                r"\btruncate\b[^;\n]*\.(?:bash|zsh|sh)_history\b|"
                r">\s*[^;\n]*\.(?:bash|zsh|sh)_history\b",
                re.IGNORECASE,
            ),
        ),
        (),
    ),
    (
        "T1136.001",
        "Create Account: Local Account",
        (re.compile(r"\b(?:useradd|adduser)\b", re.IGNORECASE),),
        (),
    ),
    (
        "T1098.004",
        "Account Manipulation: SSH Authorized Keys",
        (
            re.compile(
                r"\.ssh/authorized_keys\b|\bssh-copy-id\b",
                re.IGNORECASE,
            ),
        ),
        (re.compile(r"\.ssh/authorized_keys\b", re.IGNORECASE),),
    ),
    (
        "T1140",
        "Deobfuscate/Decode Files or Information",
        (
            re.compile(
                r"\bbase64\s+(?:-[dD]|--decode)\b|"
                r"\bopenssl\s+enc\b[^;\n]*\s-d\b|\bxxd\s+-r\b",
                re.IGNORECASE,
            ),
        ),
        (),
    ),
    (
        "T1543.002",
        "Create or Modify System Process: Systemd Service",
        (
            re.compile(
                r"\bsystemctl\s+(?:enable|start|daemon-reload)\b|"
                r"/etc/systemd/system/[^/\s]+\.service\b",
                re.IGNORECASE,
            ),
        ),
        (re.compile(r"/etc/systemd/system/[^/\s]+\.service\b", re.IGNORECASE),),
    ),
    (
        "T1547.006",
        "Boot or Logon Autostart Execution: Kernel Modules and Extensions",
        (
            re.compile(
                r"\b(?:insmod|modprobe)\b|"
                r"/etc/modules(?:-load\.d/[^/\s]+)?\b",
                re.IGNORECASE,
            ),
        ),
        (
            re.compile(
                r"/etc/modules(?:-load\.d/[^/\s]+)?\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "T1546.004",
        "Event Triggered Execution: Unix Shell Configuration Modification",
        (
            re.compile(
                r"\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile)\b|"
                r"/etc/profile(?:\.d/[\w.-]+)?\b",
                re.IGNORECASE,
            ),
        ),
        (
            re.compile(
                r"\.(?:bashrc|bash_profile|bash_login|profile|zshrc|zprofile)\b|"
                r"/etc/profile(?:\.d/[\w.-]+)?\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "T1070.004",
        "Indicator Removal: File Deletion",
        (re.compile(r"\brm\b", re.IGNORECASE),),
        (),
    ),
    (
        "T1082",
        "System Information Discovery",
        (
            re.compile(
                r"\b(?:uname|hostname|lscpu|lsb_release)\b|/proc/(?:version|cpuinfo|meminfo)\b",
                re.IGNORECASE,
            ),
        ),
        (re.compile(r"/proc/(?:version|cpuinfo|meminfo)\b", re.IGNORECASE),),
    ),
    (
        "T1083",
        "File and Directory Discovery",
        (
            re.compile(
                r"\b(?:ls|find|locate|tree|stat|du|file|readlink)\b",
                re.IGNORECASE,
            ),
        ),
        (),
    ),
    (
        "T1087.001",
        "Account Discovery: Local Account",
        (
            re.compile(r"/etc/passwd\b|\bgetent\s+passwd\b", re.IGNORECASE),
        ),
        (re.compile(r"/etc/passwd\b", re.IGNORECASE),),
    ),
    (
        "T1105",
        "Ingress Tool Transfer",
        (re.compile(r"\b(?:wget|curl|tftp|scp|sftp)\b", re.IGNORECASE),),
        (),
    ),
    (
        "T1552.001",
        "Unsecured Credentials: Credentials In Files",
        (
            re.compile(
                r"/(?:[^/\s]+/)*(?:\.env|credentials?(?:\.[\w.-]+)?|"
                r"secrets?(?:\.[\w.-]+)?)\b",
                re.IGNORECASE,
            ),
        ),
        (
            re.compile(
                r"/(?:[^/\s]+/)*(?:\.env|credentials?(?:\.[\w.-]+)?|"
                r"secrets?(?:\.[\w.-]+)?)\b",
                re.IGNORECASE,
            ),
        ),
    ),
    (
        "T1562.004",
        "Impair Defenses: Disable or Modify System Firewall",
        (
            re.compile(
                r"\bufw\s+disable\b|\biptables\s+(?:-F|--flush|-D)\b|"
                r"\bnft\s+flush\s+ruleset\b",
                re.IGNORECASE,
            ),
        ),
        (),
    ),
    (
        "T1560.001",
        "Archive Collected Data: Archive via Utility",
        (
            re.compile(r"\b(?:tar|zip|gzip|bzip2|xz|7z)\b", re.IGNORECASE),
        ),
        (
            re.compile(
                r"\.(?:tar(?:\.(?:gz|bz2|xz))?|tgz|zip|7z|gz|bz2|xz)\b",
                re.IGNORECASE,
            ),
        ),
    ),
)


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return file.read()
    except FileNotFoundError:
        return ""


def get_proxy_connection_info(session_id, connection_json):
    try:
        connection = json.loads(connection_json)
    except json.JSONDecodeError:
        return connection_json

    if not isinstance(connection, dict):
        return connection_json

    started = connection.get("started")
    if not isinstance(started, str):
        return connection_json

    nearest_event = None
    for line_number, line in enumerate(read_file(PROXY_LOG_PATH).splitlines(), 1):
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            app.logger.warning(
                "Ignoring malformed proxy log entry on line %d", line_number
            )
            continue

        if not isinstance(event, dict):
            app.logger.warning(
                "Ignoring invalid proxy log entry on line %d", line_number
            )
            continue

        event_time = event.get("time")
        if (
            isinstance(event_time, str)
            and event_time <= started
            and (
                nearest_event is None
                or event_time > nearest_event["time"]
            )
        ):
            nearest_event = event

    if nearest_event is None:
        return connection_json

    return json.dumps(
        {
            "session_id": session_id,
            "ip": nearest_event.get("ip", "unknown"),
            "started": nearest_event["time"],
            "port": nearest_event.get("port", "unknown"),
        },
        indent=2,
    )


def identify_mitre_techniques(commands, file_events):
    command_lines = commands.splitlines()
    file_lines = file_events.splitlines()
    detections = []

    for technique_id, name, command_patterns, file_patterns in MITRE_RULES:
        evidence = []
        seen = set()
        for lines, patterns in (
            (command_lines, command_patterns),
            (file_lines, file_patterns),
        ):
            for line in lines:
                if line.strip() and any(pattern.search(line) for pattern in patterns):
                    clean_line = line.strip()
                    if clean_line not in seen:
                        evidence.append(clean_line)
                        seen.add(clean_line)
        if evidence:
            detections.append(
                {"id": technique_id, "name": name, "evidence": evidence}
            )

    return detections


def get_session_dir(session_id):
    if not SESSION_ID_PATTERN.fullmatch(session_id):
        abort(404)

    session_dir = os.path.join(DB_PATH, session_id)
    if os.path.islink(session_dir) or not os.path.isdir(session_dir):
        abort(404)
    return session_dir


def get_source_session_dir(session_id):
    session_dir = os.path.join(SOURCE_SESSION_PATH, session_id)
    if os.path.islink(session_dir):
        abort(404)
    return session_dir


def get_csrf_token():
    token = session.get("csrf_token")
    if token is None:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


def get_sessions():
    sessions = []
    if not os.path.isdir(DB_PATH):
        return sessions

    for session_id in os.listdir(DB_PATH):
        session_dir = os.path.join(DB_PATH, session_id)
        if not os.path.isdir(session_dir):
            continue
        if not os.path.isfile(os.path.join(session_dir, ".complete")):
            continue

        try:
            with open(
                os.path.join(session_dir, "connection.json"), encoding="utf-8"
            ) as file:
                connection = json.load(file)
        except (FileNotFoundError, json.JSONDecodeError):
            connection = {}

        commands = read_file(os.path.join(session_dir, "commands.log"))
        file_events = read_file(os.path.join(session_dir, "files.log"))
        techniques = identify_mitre_techniques(commands, file_events)
        sessions.append(
            {
                "id": session_id,
                "ip": connection.get("ip", "unknown"),
                "started": connection.get("started", "unknown"),
                "commands_count": len(commands.splitlines()),
                "triggers_count": len(
                    read_file(os.path.join(session_dir, "triggers.log")).splitlines()
                ),
                "techniques": techniques,
            }
        )

    sessions.sort(key=lambda session: session["started"], reverse=True)
    return sessions


@app.route("/")
def index():
    sessions = get_sessions()
    return render_template(
        "index.html",
        sessions=sessions,
        total_attacks=len(sessions),
        unique_ips=len({session["ip"] for session in sessions}),
        total_triggers=sum(session["triggers_count"] for session in sessions),
        total_techniques=sum(len(session["techniques"]) for session in sessions),
    )


@app.route("/session/<session_id>")
def session_detail(session_id):
    session_dir = get_session_dir(session_id)
    if not os.path.isfile(os.path.join(session_dir, ".complete")):
        abort(404)

    commands = read_file(os.path.join(session_dir, "commands.log"))
    file_events = read_file(os.path.join(session_dir, "files.log"))

    return render_template(
        "detail.html",
        session_id=session_id,
        connection=get_proxy_connection_info(
            session_id,
            read_file(os.path.join(session_dir, "connection.json")),
        ),
        commands=commands,
        triggers=read_file(os.path.join(session_dir, "triggers.log")),
        terminal=read_file(os.path.join(session_dir, "terminal.log")),
        file_events=file_events,
        techniques=identify_mitre_techniques(commands, file_events),
        max_visible_evidence=MAX_VISIBLE_EVIDENCE,
        files=[
            name
            for name in SESSION_FILES
            if os.path.isfile(os.path.join(session_dir, name))
            and not os.path.islink(os.path.join(session_dir, name))
        ],
        csrf_token=get_csrf_token(),
    )


@app.route("/session/<session_id>/files/<filename>/download")
def download_session_file(session_id, filename):
    if filename not in SESSION_FILES:
        abort(404)

    session_dir = get_session_dir(session_id)
    if not os.path.isfile(os.path.join(session_dir, ".complete")):
        abort(404)

    file_path = os.path.join(session_dir, filename)
    if not os.path.isfile(file_path) or os.path.islink(file_path):
        abort(404)

    return send_from_directory(session_dir, filename, as_attachment=True)


@app.route("/session/<session_id>/delete", methods=["POST"])
def delete_session(session_id):
    token = session.get("csrf_token", "")
    submitted_token = request.form.get("csrf_token", "")
    if not token or not hmac.compare_digest(token, submitted_token):
        abort(400)

    session_dir = get_session_dir(session_id)
    if not os.path.isfile(os.path.join(session_dir, ".complete")):
        abort(409)

    source_session_dir = get_source_session_dir(session_id)
    if os.path.isdir(source_session_dir):
        shutil.rmtree(source_session_dir)
    shutil.rmtree(session_dir)
    return redirect(url_for("index"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
