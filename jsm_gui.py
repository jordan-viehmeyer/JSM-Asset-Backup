"""Local, capability-protected browser interface for the Assets CLI."""

import ast
import logging
import math
import os
import re
import secrets
import threading
import time
import webbrowser
from pathlib import Path

import requests
from flask import Flask, abort, redirect, render_template, request, session, url_for
from waitress import create_server

import jsm_assets as assets


class TargetError(ValueError):
    pass


def verify_target(cfg):
    response = requests.get(f"https://{cfg.site}/_edge/tenant_info", timeout=30,
                            allow_redirects=False)
    response.raise_for_status()
    cloud_id = response.json()["cloudId"]
    if not assets._UUID_RE.fullmatch(cloud_id):
        raise TargetError("The site returned an invalid cloud ID.")
    if cfg.cloud_id and cfg.cloud_id.lower() != cloud_id.lower():
        raise TargetError("ATLASSIAN_CLOUD_ID does not match the configured site.")
    response = requests.get(
        f"https://api.atlassian.com/ex/jira/{cloud_id}/rest/servicedeskapi/assets/workspace",
        auth=(cfg.email, cfg.token), headers={"Accept": "application/json"},
        timeout=30, allow_redirects=False)
    response.raise_for_status()
    workspaces = [w.get("workspaceId") for w in response.json().get("values", [])]
    workspaces = [w for w in workspaces if isinstance(w, str) and assets._UUID_RE.fullmatch(w)]
    if cfg.workspace_id:
        if cfg.workspace_id.lower() not in {w.lower() for w in workspaces}:
            raise TargetError("ATLASSIAN_WORKSPACE_ID is not accessible on the configured site.")
        workspace_id = cfg.workspace_id
    elif workspaces:
        workspace_id = workspaces[0]
    else:
        raise TargetError("No accessible Assets workspace found. Check Assets access and permissions.")
    return cloud_id, workspace_id


def create_app(host, capability):
    app = Flask(__name__)
    app.config["LOCAL_HOST"] = host
    app.secret_key = secrets.token_bytes(32)
    app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict",
                      MAX_CONTENT_LENGTH=16384)
    lock = threading.Lock()
    jobs = {}
    confirmations = {}

    @app.before_request
    def protect():
        if request.host != app.config["LOCAL_HOST"]:
            abort(400)
        if request.endpoint not in ("index", "static"):
            if not secrets.compare_digest(
                request.headers.get("X-JSM-Capability", "").encode(), capability.encode()
            ):
                abort(403)
        if request.method == "POST":
            if request.headers.get("Origin") != f"http://{app.config['LOCAL_HOST']}":
                abort(403)
            if request.endpoint != "authenticate":
                if not session.get("authenticated") or not secrets.compare_digest(
                    request.form.get("csrf", "").encode(), session.get("csrf", "missing").encode()
                ):
                    abort(403)
        elif request.endpoint not in ("index", "static") and not session.get("authenticated"):
            abort(403)

    @app.after_request
    def headers(response):
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; script-src 'self'; style-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        )
        return response

    @app.get("/")
    def index():
        return render_template("login.html")

    @app.get("/app")
    def app_page():
        return render_template("index.html", csrf=session["csrf"],
                               job_id=session.get("job_id"))

    @app.post("/authenticate")
    def authenticate():
        if not secrets.compare_digest(request.form.get("capability", "").encode(), capability.encode()):
            abort(403)
        session.clear()
        session["authenticated"] = True
        session["csrf"] = secrets.token_urlsafe(32)
        return "", 204

    def options(kind):
        path = request.form.get("path", "").strip()
        if not path or len(path) > 4096 or "\x00" in path:
            raise ValueError("Enter a local directory path.")
        keys = [key.strip() for key in request.form.get("schemas", "").splitlines()
                if key.strip()]
        if len(keys) > 100 or any(len(key) > 128 or any(ord(c) < 32 for c in key)
                                  for key in keys):
            raise ValueError("Enter at most 100 schema keys, one per line.")
        try:
            delay = float(request.form.get("delay", "0.3"))
            if not math.isfinite(delay) or delay < 0 or delay > 3600:
                raise ValueError
        except ValueError:
            raise ValueError("API delay must be between 0 and 3600 seconds.")
        try:
            safe_root = Path.home().resolve()
            normalized_path = os.path.join(os.path.abspath(os.path.expanduser(path)), "")
            root = str(safe_root)
            if not normalized_path.startswith(os.path.join(root, "")):
                raise ValueError
            resolved_path = Path(normalized_path).resolve()
            if not (resolved_path == safe_root or safe_root in resolved_path.parents):
                raise ValueError
        except (OSError, RuntimeError, ValueError):
            raise ValueError("Enter a local directory path inside your home directory.")
        result = dict(path=str(resolved_path), only=keys, delay=delay)
        if kind == "backup":
            result["azure"] = request.form.get("azure") == "on"
        else:
            result.update(create_structure=request.form.get("create_structure") == "on",
                          overwrite=request.form.get("overwrite") == "on",
                          dry_run=request.form.get("dry_run") == "on")
        return result

    def config():
        try:
            return assets.Config()
        except SystemExit as exc:
            message = str(exc)
            if (message.startswith("Missing required env var: ATLASSIAN_") or
                message in ("ATLASSIAN_SITE must look like mycompany.atlassian.net",
                            "ATLASSIAN_CLOUD_ID must be a UUID",
                            "ATLASSIAN_WORKSPACE_ID must be a UUID")):
                raise ValueError(message)
            raise ValueError("Invalid configuration; check your environment and .env file.")

    class Activity(logging.Handler):
        def __init__(self, job):
            super().__init__()
            self.job = job
            self.thread_id = threading.get_ident()

        def emit(self, record):
            if record.thread != self.thread_id:
                return
            message = record.getMessage()
            if record.levelno >= logging.WARNING:
                self.job["warnings"] = True
                if message.startswith("User/group/status/version/project/confluence values"):
                    message = "User, group, status, version, project and Confluence values are not restored."
                else:
                    status = re.search(r"\b(4\d\d|5\d\d) (?:Client|Server) Error\b", message)
                    category = ("Reference linking" if "linking references" in message else
                                "Attribute restore" if "attribute" in message.lower() else
                                "Schema or object export/restore")
                    message = (category + " failed with HTTP " + status.group(1) +
                               "; check authentication and permissions." if status else
                               category + " was skipped or failed. Review the snapshot and CLI documentation.")
            elif not any(mark in message for mark in (
                "[dry-run]", "Backup complete:", "mapping written to", "Restore finished:"
            )):
                return
            if "Backup complete: " in message:
                path = message.split("Backup complete: ", 1)[1]
                message = f"Backup snapshot: {path}; summary: {path}/{assets.SUMMARY_FILE}"
            if "Restore finished: " in message:
                try:
                    stats = ast.literal_eval(message.split("Restore finished: ", 1)[1])
                    if stats.get("unresolved_refs", 0):
                        self.job["warnings"] = True
                except (ValueError, SyntaxError, AttributeError):
                    self.job["warnings"] = True
            # API errors can contain URLs, asset data, or credentials.
            message = re.sub(r"https?://\S+", "[URL omitted]", message)
            for value in (self.job["token"], self.job["email"]):
                if value:
                    message = message.replace(value, "[redacted]")
            with lock:
                self.job["activity"].append(message[:1000])
                self.job["activity"] = self.job["activity"][-100:]

    def start(kind, opts, cfg):
        with lock:
            if any(job["state"] == "running" for job in jobs.values()):
                raise ValueError("An operation is already running. Wait for it to finish.")
            job_id = secrets.token_urlsafe(24)
            job = dict(state="running", activity=[], warnings=False,
                       token=cfg.token, email=cfg.email)
            jobs[job_id] = job

        def work():
            handler = Activity(job)
            assets.log.addHandler(handler)
            old_level = assets.log.level
            assets.log.setLevel(logging.INFO)
            try:
                if kind == "backup":
                    code = assets.run_backup(cfg, output=opts["path"], only=opts["only"],
                                             azure=opts["azure"], delay=opts["delay"])
                else:
                    code = assets.run_restore(cfg, path=opts["path"], only=opts["only"],
                                              create_structure=opts["create_structure"],
                                              overwrite=opts["overwrite"],
                                              dry_run=opts["dry_run"], assume_yes=True,
                                              delay=opts["delay"], safe_root=Path.home().resolve())
                state = "failure" if code not in (0, 2) else (
                    "partial" if code == 2 or job["warnings"] else "success")
            except requests.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else "unknown"
                job["activity"].append(f"Atlassian or Azure API returned HTTP {status}. Check authentication and permissions.")
                state = "failure"
            except SystemExit as exc:
                message = str(exc)
                known = ("No Assets workspace found", "Azure upload needs extra packages:",
                         "Set AZURE_STORAGE_CONNECTION_STRING or")
                job["activity"].append(message if message.startswith(known) else
                                       "Operation stopped. Check configuration, Azure dependencies, and the snapshot path.")
                state = "failure"
            except Exception:
                job["activity"].append("Operation failed. Check connectivity, permissions, and the local snapshot path.")
                state = "failure"
            finally:
                assets.log.removeHandler(handler)
                assets.log.setLevel(old_level)
                with lock:
                    job["state"] = state
                    job.pop("token", None)
                    job.pop("email", None)

        threading.Thread(target=work, daemon=True).start()
        return job_id

    def review_restore(opts, cfg, selected, csrf):
        with lock:
            if any(job["state"] == "running" for job in jobs.values()):
                raise ValueError("An operation is already running. Wait for it to finish.")
            job_id = secrets.token_urlsafe(24)
            job = dict(state="running", activity=["Verifying the target site and workspace."])
            jobs[job_id] = job

        def verify():
            try:
                cloud_id, workspace_id = verify_target(cfg)
                nonce = secrets.token_urlsafe(32)
                with lock:
                    now = time.monotonic()
                    for key, item in list(confirmations.items()):
                        if item[3] < now or item[2] == csrf:
                            del confirmations[key]
                    confirmations[nonce] = (opts, cfg.site, csrf, now + 600,
                                             cloud_id, workspace_id)
                    job.update(state="review", nonce=nonce, opts=opts, site=cfg.site,
                               selected=selected, workspace_id=workspace_id, csrf=csrf)
            except requests.HTTPError as exc:
                status = exc.response.status_code if exc.response is not None else "unknown"
                with lock:
                    job.update(state="failure", activity=[f"Target verification returned HTTP {status}. Check authentication and permissions."])
            except TargetError as exc:
                with lock:
                    job.update(state="failure", activity=[str(exc)])
            except Exception:
                with lock:
                    job.update(state="failure", activity=["Could not verify the target site and workspace. Check connectivity and configuration."])

        threading.Thread(target=verify, daemon=True).start()
        return job_id

    @app.post("/operation/<kind>")
    def operation(kind):
        if kind not in ("backup", "restore"):
            abort(404)
        try:
            opts = options(kind)
            cfg = config()
            if kind == "restore":
                try:
                    safe_root = Path.home().resolve()
                    opts["path"] = str(assets.resolve_snapshot(opts["path"], safe_root))
                    available = [d.name for d in assets._schema_dirs(Path(opts["path"]), safe_root)]
                except (SystemExit, OSError):
                    raise ValueError("No readable snapshot found at that path.")
                selected = [k for k in available if not opts["only"] or
                            k.upper() in {v.upper() for v in opts["only"]}]
                if not selected:
                    raise ValueError("No matching schema folders in the snapshot.")
                if not opts["dry_run"]:
                    for key in selected:
                        try:
                            meta = assets._load_json(
                                Path(opts["path"]) / key / assets.META_FILE, safe_root)
                        except (OSError, ValueError):
                            raise ValueError("Cannot read schema metadata; check the selected snapshot.")
                        if not isinstance(meta, dict) or meta.get("key") != key:
                            raise ValueError("Schema folder names must match their metadata keys before restoring.")
                if not opts["dry_run"]:
                    job_id = review_restore(opts, cfg, selected, session["csrf"])
                    session["job_id"] = job_id
                    return redirect(url_for("job_status", job_id=job_id), code=303)
            job_id = start(kind, opts, cfg)
            session["job_id"] = job_id
            return redirect(url_for("job_status", job_id=job_id), code=303)
        except ValueError as exc:
            return render_template("error.html", error=str(exc))

    @app.post("/confirm")
    def confirm():
        with lock:
            item = confirmations.pop(request.form.get("nonce", ""), None)
        if (not item or item[2] != session["csrf"] or item[3] < time.monotonic()
                or request.form.get("confirm") != "on"):
            return render_template("error.html", error="Restore was not confirmed; review it again.")
        try:
            cfg = config()
            if cfg.site != item[1]:
                raise ValueError("The target site changed; review the restore again.")
            if ((cfg.cloud_id and cfg.cloud_id.lower() != item[4].lower()) or
                (cfg.workspace_id and cfg.workspace_id.lower() != item[5].lower())):
                raise ValueError("The configured IDs changed; review the restore again.")
            cfg.cloud_id, cfg.workspace_id = item[4], item[5]
            job_id = start("restore", item[0], cfg)
            session["job_id"] = job_id
            return redirect(url_for("job_status", job_id=job_id), code=303)
        except ValueError as exc:
            return render_template("error.html", error=str(exc))

    @app.get("/status/<job_id>")
    def job_status(job_id):
        with lock:
            job = jobs.get(job_id)
            if not job:
                abort(404)
            if job["state"] == "review":
                if job["csrf"] != session["csrf"]:
                    abort(403)
                return render_template("confirm.html", csrf=session["csrf"],
                                       nonce=job["nonce"], opts=job["opts"], site=job["site"],
                                       selected=job["selected"], workspace_id=job["workspace_id"])
            snapshot = {k: job[k] for k in ("state", "activity")}
            snapshot["activity"] = list(snapshot["activity"])
        return render_template("status.html", job=snapshot, job_id=job_id)

    return app


def launch():
    capability = secrets.token_urlsafe(32)
    # Construct the server before printing the URL so an OS-assigned port can be used.
    app = create_app("pending", capability)
    server = create_server(app, host="127.0.0.1", port=0, threads=4,
                           ident="JSM Assets local GUI")
    host = f"127.0.0.1:{server.effective_port}"
    app.config["LOCAL_HOST"] = host
    url = f"http://{host}/#{capability}"
    print(f"Open this private URL in your browser: {url}", flush=True)
    webbrowser.open(url)
    try:
        server.run()
    except KeyboardInterrupt:
        pass
    finally:
        server.close()
