
from flask import Flask, render_template, request, jsonify
from concurrent.futures import ThreadPoolExecutor, as_completed
import ssl
import socket
from datetime import datetime, timezone
import os
import uuid
import threading
from collections import Counter

app = Flask(__name__)
MAX_WORKERS = 50
PROFILE_DIR = "profiles"
JOBS = {}
JOBS_LOCK = threading.Lock()

if not os.path.exists(PROFILE_DIR):
    os.makedirs(PROFILE_DIR)

def check_ssl(host):
    host = host.strip().replace("https://", "").replace("http://", "")
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()
                cipher = ssock.cipher()
                tls_version = ssock.version()

        expiry_date = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_remaining = (expiry_date - datetime.now(timezone.utc)).days

        if days_remaining < 0:
            status = "EXPIRED"
        elif days_remaining < 30:
            status = "EXPIRING SOON"
        else:
            status = "VALID"

        subject = dict(x[0] for x in cert['subject'])
        issuer = dict(x[0] for x in cert['issuer'])

        san_list = []
        if 'subjectAltName' in cert:
            san_list = [entry[1] for entry in cert['subjectAltName']]

        return {
            "Host": host,
            "Status": status,
            "Days_Left": days_remaining,
            "CN": subject.get('commonName', '-'),
            "Issuer": issuer.get('commonName', '-'),
            "TLS": tls_version,
            "Cipher": cipher[0] if cipher else "-",
            "SAN": ", ".join(san_list),
            "Error_Detail": "-"
        }
    except socket.gaierror:
        error_detail = "DNS_RESOLUTION_FAILED"
    except socket.timeout:
        error_detail = "CONNECTION_TIMEOUT"
    except ConnectionRefusedError:
        error_detail = "CONNECTION_REFUSED"
    except ssl.SSLCertVerificationError:
        error_detail = "CERT_VERIFICATION_FAILED"
    except ssl.SSLError as err:
        error_detail = f"SSL_ERROR: {err.__class__.__name__}"
    except OSError as err:
        error_detail = f"NETWORK_ERROR: {err.__class__.__name__}"
    except Exception as err:
        error_detail = f"UNEXPECTED_ERROR: {err.__class__.__name__}"

    return {
        "Host": host,
        "Status": "ERROR",
        "Days_Left": -1,
        "CN": "-",
        "Issuer": "-",
        "TLS": "-",
        "Cipher": "-",
        "SAN": "-",
        "Error_Detail": error_detail
    }

def _create_summary(results):
    return dict(Counter(item.get("Status", "ERROR") for item in results))

def _run_check_job(job_id, hosts):
    results = []
    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [executor.submit(check_ssl, host) for host in hosts]
        for future in as_completed(futures):
            result = future.result()
            results.append(result)
            with JOBS_LOCK:
                job = JOBS.get(job_id)
                if job:
                    job["completed"] += 1

    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return
        job["results"] = results
        job["summary"] = _create_summary(results)
        job["state"] = "DONE"

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/check", methods=["POST"])
def check():
    hosts = request.json.get("urls", [])
    results = []

    with ThreadPoolExecutor(max_workers=MAX_WORKERS) as executor:
        futures = [executor.submit(check_ssl, host) for host in hosts]
        for future in as_completed(futures):
            results.append(future.result())

    summary = _create_summary(results)

    return jsonify({
        "summary": summary,
        "data": results
    })

@app.route("/check/start", methods=["POST"])
def start_check():
    data = request.get_json(silent=True) or {}
    hosts = data.get("urls", [])
    if not isinstance(hosts, list):
        return jsonify({"error": "Invalid payload: urls must be a list"}), 400

    hosts = [str(h).strip() for h in hosts if str(h).strip()]
    if not hosts:
        return jsonify({"error": "No hosts provided"}), 400

    job_id = str(uuid.uuid4())
    with JOBS_LOCK:
        JOBS[job_id] = {
            "state": "RUNNING",
            "total": len(hosts),
            "completed": 0,
            "results": [],
            "summary": {}
        }

    thread = threading.Thread(target=_run_check_job, args=(job_id, hosts), daemon=True)
    thread.start()
    return jsonify({"job_id": job_id})

@app.route("/check/status/<job_id>", methods=["GET"])
def check_status(job_id):
    with JOBS_LOCK:
        job = JOBS.get(job_id)
        if not job:
            return jsonify({"error": "Job not found"}), 404

        total = job["total"]
        completed = job["completed"]
        percent = int((completed / total) * 100) if total > 0 else 0
        response = {
            "state": job["state"],
            "progress": {
                "total": total,
                "completed": completed,
                "percent": percent
            }
        }
        if job["state"] == "DONE":
            response["summary"] = job["summary"]
            response["data"] = job["results"]
        return jsonify(response)

@app.route("/check/cleanup/<job_id>", methods=["DELETE"])
def cleanup_job(job_id):
    with JOBS_LOCK:
        if job_id in JOBS:
            del JOBS[job_id]
            return jsonify({"message": "Job removed"})
    return jsonify({"message": "Not found"}), 404

# PROFILE CRUD
@app.route("/profiles")
def list_profiles():
    profiles = [f.replace(".txt","") for f in os.listdir(PROFILE_DIR) if f.endswith(".txt")]
    return jsonify({"profiles": profiles})

@app.route("/profiles/<username>")
def load_profile(username):
    path = os.path.join(PROFILE_DIR, f"{username}.txt")
    if os.path.exists(path):
        with open(path, "r") as f:
            hosts = f.read().splitlines()
        return jsonify({"hosts": hosts})
    return jsonify({"hosts": []})

@app.route("/profiles", methods=["POST"])
def create_or_update_profile():
    username = request.json.get("username")
    hosts = request.json.get("hosts", [])
    path = os.path.join(PROFILE_DIR, f"{username}.txt")
    with open(path, "w") as f:
        for h in hosts:
            f.write(h + "\n")
    return jsonify({"message": "Profile saved"})

@app.route("/profiles/<username>", methods=["DELETE"])
def delete_profile(username):
    path = os.path.join(PROFILE_DIR, f"{username}.txt")
    if os.path.exists(path):
        os.remove(path)
        return jsonify({"message": "Deleted"})
    return jsonify({"message": "Not found"}), 404

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000)
