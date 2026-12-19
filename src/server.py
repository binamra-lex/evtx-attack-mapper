"""server.py - JSON API + the dashboard page."""
import html
import os
import time

from flask import Flask, Response, jsonify, request, send_from_directory
from werkzeug.utils import secure_filename

from ingest import ingest_file
from navigator_export import build_layer

STATIC = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")


def build_report(store, engine):
    s, rows, esc = store.summary(), store.recent_matches(150), html.escape
    sev = {x["severity"]: x["count"] for x in s["by_severity"]}
    tr = "".join(f"<tr><td><code>{esc(t['technique'])}</code></td><td>{esc(t['technique_name'])}</td>"
                 f"<td>{esc(t['tactic'])}</td><td>{t['count']}</td></tr>" for t in s["by_technique"])
    dr = "".join(
        f"<tr><td>{esc(time.strftime('%H:%M:%S', time.localtime(m['detected_at'])))}</td>"
        f"<td class='{esc(m['severity'])}'>{esc(m['severity'])}</td><td>{esc(m['rule_name'])}</td>"
        f"<td>{esc(m['technique'])}</td><td>{esc(m['computer'] or '')}</td>"
        f"<td><code>{esc(' | '.join(str(v) for v in (m['details'] or {}).values())[:220])}</code></td></tr>" for m in rows)
    return f"""<!doctype html><meta charset="utf-8"><title>EVTX Mapper report</title>
<style>body{{font:14px/1.5 "Segoe UI",system-ui,sans-serif;max-width:1000px;margin:36px auto;padding:0 20px;color:#0a2347}}
h1{{margin:0}}h2{{margin-top:34px;border-bottom:2px solid #cfe0f5;padding-bottom:6px}}table{{border-collapse:collapse;width:100%;font-size:13px}}
td,th{{padding:7px 10px;border-bottom:1px solid #dde8f6;text-align:left;vertical-align:top}}th{{background:#eef5fd}}
.kpi{{display:flex;gap:14px;margin:18px 0}}.kpi div{{flex:1;padding:14px;border-radius:12px;background:#eef5fd}}.kpi b{{font-size:26px;display:block}}
.critical,.high{{color:#b3261e;font-weight:600}}.medium{{color:#946200;font-weight:600}}.low{{color:#0f6cbd;font-weight:600}}code{{font-size:12px;word-break:break-all}}</style>
<h1>EVTX Mapper - detection report</h1><p>Generated {esc(time.strftime('%Y-%m-%d %H:%M:%S'))} &middot; mode: {esc(engine.source.mode)}</p>
<div class="kpi"><div><b>{s['total_events']:,}</b>events checked</div><div><b>{s['total_matches']:,}</b>detections</div>
<div><b>{s['high_risk']:,}</b>high or critical</div><div><b>{s['unique_techniques']}</b>techniques</div></div>
<p>Critical: {sev.get('critical',0)} &middot; High: {sev.get('high',0)} &middot; Medium: {sev.get('medium',0)} &middot; Low: {sev.get('low',0)}</p>
<h2>MITRE ATT&amp;CK techniques seen</h2><table><tr><th>ID</th><th>Name</th><th>Tactic</th><th>Detections</th></tr>{tr}</table>
<h2>Latest detections</h2><table><tr><th>Time</th><th>Risk</th><th>Rule</th><th>Technique</th><th>Computer</th><th>Evidence</th></tr>{dr}</table>"""


def create_app(engine, store, data_dir="data"):
    app = Flask(__name__, static_folder=STATIC, static_url_path="/static")
    app.config["MAX_CONTENT_LENGTH"] = 300 * 1024 * 1024

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.get("/api/status")
    def status():
        return jsonify(engine.status())

    @app.get("/api/summary")
    def summary():
        return jsonify(store.summary())

    @app.get("/api/matches")
    def matches():
        return jsonify(store.recent_matches(limit=min(int(request.args.get("limit", 50)), 500),
                                            since_id=int(request.args.get("since_id", 0))))

    @app.get("/api/timeline")
    def timeline():
        return jsonify(store.timeline(int(request.args.get("last", 60))))

    @app.get("/api/trend")
    def trend():
        return jsonify(store.trend(request.args.get("range", "24h"), min_bucket=engine.tick))

    @app.get("/api/rules")
    def rules():
        return jsonify(engine.ruleset.rules)

    @app.get("/api/layer")
    def layer():
        """Live ATT&CK Navigator layer built from everything detected so far."""
        fake = []
        for t in store.summary()["by_technique"]:
            fake += [{"technique": t["technique"]}] * t["count"]
        return jsonify(build_layer(fake, "EVTX Live Detections"))

    @app.get("/api/report")
    def report():
        return Response(build_report(store, engine), mimetype="text/html",
                        headers={"Content-Disposition": "attachment; filename=evtx-mapper-report.html"})

    @app.post("/api/control")
    def control():
        action = (request.get_json(silent=True) or {}).get("action")
        if action == "pause":
            engine.pause()
        elif action == "resume":
            engine.resume()
        else:
            return jsonify({"error": "action must be pause or resume"}), 400
        return jsonify(engine.status())

    @app.post("/api/upload")
    def upload():
        if not hasattr(engine.source, "add_scenario"):
            return jsonify({"error": "Loading files only works in replay mode."}), 400
        results = []
        for f in request.files.getlist("files"):
            name = secure_filename(f.filename or "")
            if not name.lower().endswith(".evtx"):
                results.append({"name": name or "(no name)", "error": "Not an .evtx file"})
                continue
            folder = os.path.join(data_dir, "uploads")
            os.makedirs(folder, exist_ok=True)
            path = os.path.join(folder, name)
            f.save(path)
            with open(path, "rb") as fh:
                if fh.read(8) != b"ElfFile\x00":
                    os.remove(path)
                    results.append({"name": name, "error": "This doesn't look like a Windows event log"})
                    continue
            try:
                entry = ingest_file(path, data_dir, tactic="Uploaded", max_records=1500)
            except Exception as exc:
                results.append({"name": name, "error": f"Could not read it: {str(exc)[:120]}"})
                continue
            if not entry["events"]:
                results.append({"name": name, "error": "No events found in this file"})
                continue
            engine.source.add_scenario(entry, play_next=True)
            results.append({"name": name, "events": entry["events"]})
        return jsonify({"results": results})

    @app.post("/api/reset")
    def reset():
        store.reset()
        return jsonify({"ok": True})

    return app
