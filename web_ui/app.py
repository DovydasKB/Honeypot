import os
import json
from flask import Flask, render_template, abort

app = Flask(__name__)
DB_PATH = "/app/db/sessions"

def get_sessions():
    sessions = []
    if not os.path.exists(DB_PATH):
        return sessions
    
    for session_id in os.listdir(DB_PATH):
        session_dir = os.path.join(DB_PATH, session_id)
        if not os.path.isdir(session_dir):
            continue
            
        data = {
            "id": session_id,
            "ip": "unknown",
            "started": "unknown",
            "finished": "unknown",
            "commands_count": 0,
            "triggers_count": 0
        }
        
        # Read connection metadata
        conn_file = os.path.join(session_dir, "connection.json")
        if os.path.exists(conn_file):
            try:
                with open(conn_file, "r") as f:
                    content = json.load(f)
                    data["ip"] = content.get("ip", "unknown")
                    data["started"] = content.get("started", "unknown")
            except:
                pass
                
        # Read commands
        cmd_file = os.path.join(session_dir, "commands.log")
        if os.path.exists(cmd_file):
            with open(cmd_file, "r") as f:
                cmds = f.readlines()
                data["commands_count"] = len(cmds)
                
        # Read triggers
        trigger_file = os.path.join(session_dir, "triggers.log")
        if os.path.exists(trigger_file):
            with open(trigger_file, "r") as f:
                triggers = f.readlines()
                data["triggers_count"] = len(triggers)

        sessions.append(data)
    
    # Sort by start time descending
    sessions.sort(key=lambda x: x["started"], reverse=True)
    return sessions

@app.route("/")
def index():
    sessions = get_sessions()
    total_attacks = len(sessions)
    unique_ips = len(set(s["ip"] for s in sessions))
    total_triggers = sum(s["triggers_count"] for s in sessions)
    
    return render_template("index.html", 
                           sessions=sessions, 
                           total_attacks=total_attacks, 
                           unique_ips=unique_ips, 
                           total_triggers=total_triggers)

@app.route("/session/<session_id>")
def session_detail(session_id):
    session_dir = os.path.join(DB_PATH, session_id)
    if not os.path.exists(session_dir):
        abort(404)
        
    def read_file(name):
        path = os.path.join(session_dir, name)
        if os.path.exists(path):
            with open(path, "r", errors="ignore") as f:
                return f.read()
        return ""

    return render_template("detail.html",
                           session_id=session_id,
                           connection=read_file("connection.json"),
                           commands=read_file("commands.log"),
                           triggers=read_file("triggers.log"),
                           terminal=read_file("terminal.log"))

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)