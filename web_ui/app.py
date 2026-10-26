import json
import os

from flask import Flask, abort, render_template

app = Flask(__name__)
DB_PATH = "/app/db/sessions"


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as file:
            return file.read()
    except FileNotFoundError:
        return ""


def get_sessions():
    sessions = []
    if not os.path.isdir(DB_PATH):
        return sessions

    for session_id in os.listdir(DB_PATH):
        session_dir = os.path.join(DB_PATH, session_id)
        if not os.path.isdir(session_dir):
            continue

        try:
            with open(
                os.path.join(session_dir, "connection.json"), encoding="utf-8"
            ) as file:
                connection = json.load(file)
        except (FileNotFoundError, json.JSONDecodeError):
            connection = {}

        sessions.append(
            {
                "id": session_id,
                "ip": connection.get("ip", "unknown"),
                "started": connection.get("started", "unknown"),
                "commands_count": len(
                    read_file(os.path.join(session_dir, "commands.log")).splitlines()
                ),
                "triggers_count": len(
                    read_file(os.path.join(session_dir, "triggers.log")).splitlines()
                ),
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
    )


@app.route("/session/<session_id>")
def session_detail(session_id):
    session_dir = os.path.join(DB_PATH, session_id)
    if not os.path.isdir(session_dir):
        abort(404)

    return render_template(
        "detail.html",
        session_id=session_id,
        connection=read_file(os.path.join(session_dir, "connection.json")),
        commands=read_file(os.path.join(session_dir, "commands.log")),
        triggers=read_file(os.path.join(session_dir, "triggers.log")),
        terminal=read_file(os.path.join(session_dir, "terminal.log")),
    )


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
