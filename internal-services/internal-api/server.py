from flask import Flask, jsonify

app = Flask(__name__)

@app.route("/")
def home():
    return jsonify({
        "service": "NETSHIELD Internal API",
        "status": "online",
        "environment": "isolated-lab"
    })

@app.route("/api/info")
def info():
    return jsonify({
        "server": "internal-api-01",
        "role": "Internal Network Service",
        "access": "demo-data-only",
        "message": "You reached the internal network service!"
    })

@app.route("/health")
def health():
    return jsonify({"status": "healthy"})

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8000)
