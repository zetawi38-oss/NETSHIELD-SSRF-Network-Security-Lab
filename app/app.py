from flask import Flask, render_template, request, jsonify
import urllib.request
import urllib.error
from datetime import datetime
from threading import Lock

app = Flask(__name__)

INTERNAL_API = "http://internal-api:8000/api/info"

events = []
events_lock = Lock()


def add_event(mode, result, details):
    event = {
        "time": datetime.now().strftime("%H:%M:%S"),
        "mode": mode,
        "result": result,
        "details": details
    }

    with events_lock:
        events.insert(0, event)
        del events[50:]


@app.route("/")
def dashboard():
    return render_template("index.html")


@app.route("/api/ssrf-test", methods=["POST"])
def ssrf_test():
    data = request.get_json(silent=True) or {}
    mode = data.get("mode", "")

    if mode not in ("vulnerable", "protected"):
        return jsonify({"error": "Invalid test mode"}), 400

    if mode == "protected":
        add_event(
            mode,
            "BLOCKED",
            "Access to internal services is denied by the application policy."
        )
        return jsonify({
            "status": "blocked",
            "message": "Request blocked: internal destination is not allowed.",
            "target": "Internal API"
        })

    try:
        req = urllib.request.Request(
            INTERNAL_API,
            headers={"User-Agent": "NETSHIELD-Lab"}
        )

        with urllib.request.urlopen(req, timeout=3) as response:
            body = response.read().decode("utf-8")

        add_event(
            mode,
            "ALLOWED",
            "The vulnerable application reached the internal API."
        )

        return jsonify({
            "status": "success",
            "message": "Internal service reached successfully.",
            "target": "Internal API",
            "response": body
        })

    except Exception as error:
        add_event(mode, "ERROR", str(error))
        return jsonify({
            "status": "error",
            "message": "Internal service request failed."
        }), 502


@app.route("/api/logs")
def get_logs():
    with events_lock:
        return jsonify(events)


@app.route("/api/status")
def status():
    return jsonify({
        "application": "online",
        "internal_api": "configured",
        "lab": "isolated"
    })


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
