#!/usr/bin/env python3
# reads parsed/honeypot.db + parsed/ai_insights.json and builds site/report.html
# run directly (python3 dashboard.py) or automatically at the end of report.py
import argparse
import html
import json
import os
import re
import sqlite3
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import parse_qs

from report import AI_INSIGHTS_FILE, BASE_DIR, IGNORED_IPS

DEFAULT_DB = BASE_DIR / "parsed/honeypot.db"
DEFAULT_OUT = BASE_DIR / "site/report.html"

MAX_ROWS = 100_000
FIELD_CAP = 300

HASHLIKE = re.compile(r"^(\$2[aby]\$|\$argon|\$[156]\$|[0-9a-fA-F]{32,})")
USER_KEYS = {"username", "user", "login", "user_name", "email", "uname"}
PASS_KEYS = {"password", "passwd", "pass", "pwd", "password_hash", "pw_hash"}

RANGES = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "all": None}
RANGE_LABELS = {"24h": "24 hours", "7d": "7 days", "all": "All time"}
RANGE_TITLES = {"24h": "Last 24 hours", "7d": "Last 7 days", "all": "All time"}


def connect(db_path):
    uri = Path(db_path).resolve().as_uri() + "?mode=ro"
    conn = sqlite3.connect(uri, uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA query_only = ON")
    return conn


def mask_pw(value):
    s = str(value or "")
    if not s:
        return ""
    if HASHLIKE.match(s):
        return s[:10] + "…"
    s = s[:24]
    return "*" * 4 if len(s) <= 3 else s[:2] + "*" * (len(s) - 2)


def mask_user(value):
    s = str(value or "")[:60]
    if "@" in s:
        local, _, domain = s.partition("@")
        return local[:2] + "***@" + domain
    return s


def extract_creds(body):
    if not body:
        return None, None
    s = str(body).strip()
    user, pw = None, None
    if s.startswith("{"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                for k, v in obj.items():
                    kl = str(k).lower()
                    if kl in USER_KEYS and v:
                        user = str(v)
                    elif kl in PASS_KEYS and v:
                        pw = str(v)
        except ValueError:
            pass
    elif "=" in s:
        for k, vals in parse_qs(s, keep_blank_values=False).items():
            kl = k.lower()
            if kl in USER_KEYS and vals:
                user = vals[0]
            elif kl in PASS_KEYS and vals:
                pw = vals[0]
    return user, pw


def parse_ts(value):
    if value is None:
        return None
    try:
        if isinstance(value, (int, float)) or re.fullmatch(r"\d+(\.\d+)?", str(value).strip()):
            x = float(value)
            return datetime.fromtimestamp(x / 1000.0 if x > 1e12 else x, tz=timezone.utc)
        s = str(value).strip()
        try:
            dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        except ValueError:
            dt = None
            for fmt in ("%d/%b/%Y:%H:%M:%S %z", "%Y-%m-%d %H:%M:%S,%f", "%a, %d %b %Y %H:%M:%S %Z"):
                try:
                    dt = datetime.strptime(s, fmt)
                    break
                except ValueError:
                    continue
        if dt is None:
            return None
        return (dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)).astimezone(timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None


def cap(value):
    s = str(value or "")
    return s if len(s) <= FIELD_CAP else s[:FIELD_CAP] + "…"


def top(counter, n):
    return [{"label": cap(key), "raw": str(key), "count": count} for key, count in counter.most_common(n)]


def compute_range(all_events, now, range_key):
    window = RANGES[range_key]
    cutoff = now - window if window else None
    events = [e for e in all_events if cutoff is None or (e["dt"] and e["dt"] >= cutoff)]

    ips, paths, methods, uas, countries = Counter(), Counter(), Counter(), Counter(), Counter()
    user_counts, pw_counts = Counter(), Counter()
    cred_attempts = 0
    dated = [e["dt"] for e in events if e["dt"]]

    for e in events:
        if e["ip"]:
            ips[e["ip"]] += 1
        if e["path"]:
            paths[e["path"]] += 1
        if e["method"]:
            methods[e["method"]] += 1
        if e["ua"]:
            uas[e["ua"]] += 1
        if e["country"]:
            countries[e["country"]] += 1
        if e["cred_user"] or e["cred_pw"]:
            cred_attempts += 1
            if e["cred_user"]:
                user_counts[mask_user(e["cred_user"])] += 1
            if e["cred_pw"]:
                pw_counts[e["cred_pw"]] += 1

    recent = sorted((e for e in events if e["dt"]), key=lambda e: e["dt"], reverse=True)[:25]
    return {
        "last": max(dated).isoformat() if dated else None,
        "totals": {
            "events": len(events),
            "unique_ips": len(ips),
            "logins": cred_attempts,
        },
        "top_ips": top(ips, 10),
        "top_paths": top(paths, 10),
        "countries": top(countries, 8),
        "methods": top(methods, 8),
        "user_agents": top(uas, 8),
        "creds": {
            "attempts": cred_attempts,
            "unique_users": len(user_counts),
            "unique_pws": len(pw_counts),
            "top_users": top(user_counts, 15),
            "sheep": [{"label": mask_pw(raw), "count": cnt} for raw, cnt in pw_counts.most_common(15)],
        },
        "recent": [{
            "time": e["dt"].isoformat(),
            "ip": cap(e["ip"]),
            "country": cap(e["country"]),
            "method": cap(e["method"]),
            "path": cap(e["path"]),
        } for e in recent],
    }


def load_ai():
    if not AI_INSIGHTS_FILE.is_file():
        return None
    try:
        data = json.loads(AI_INSIGHTS_FILE.read_text(encoding="utf-8"))
        return data if data.get("summary") else None
    except Exception:
        return None


def build_stats(db_path):
    conn = connect(db_path)
    try:
        rows = conn.execute(
            f"""
            SELECT
                ts,
                COALESCE(NULLIF(cf_connecting_ip, ''), src_ip) AS visitor_ip,
                cf_country,
                method,
                path,
                user_agent,
                post_body
            FROM events
            ORDER BY id DESC
            LIMIT {MAX_ROWS}
            """
        ).fetchall()
    finally:
        conn.close()

    now = datetime.now(timezone.utc)
    all_events = []
    for r in rows:
        ip = (r["visitor_ip"] or "").strip()
        if ip in IGNORED_IPS:
            continue
        path = str(r["path"] or "")
        method = (r["method"] or "").upper()
        user, pw = extract_creds(r["post_body"]) if method == "POST" else (None, None)
        all_events.append({
            "dt": parse_ts(r["ts"]),
            "ip": ip,
            "country": (r["cf_country"] or "").strip().upper(),
            "method": method,
            "path": path,
            "ua": r["user_agent"] or "",
            "cred_user": user,
            "cred_pw": pw,
        })

    return {
        "generated": now.isoformat(),
        "rows_scanned": len(rows),
        "db": Path(db_path).name,
        "ai": load_ai(),
        "by_range": {rk: compute_range(all_events, now, rk) for rk in RANGES},
    }


# HTML builders
def esc(value):
    return html.escape(str(value), quote=True)


def fmt(n):
    return f"{int(n):,}"


def when(iso):
    return iso[:16].replace("T", " ") if iso else "none yet"


def step5(fraction, floor=5):
    return max(floor, min(100, int(round(fraction * 100 / 5.0)) * 5))


def bars_html(rows, empty, link_vt=False):
    if not rows:
        return f'<p class="subtitle">{esc(empty)}</p>'
    biggest = rows[0]["count"] or 1
    out = ['<ul class="bars">']
    for r in rows:
        label = r["label"] or "(blank)"
        count = fmt(r["count"])
        if link_vt and r["raw"]:
            safe_ip = esc(r["raw"])
            name_html = f'<span class="name"><a href="https://www.virustotal.com/gui/ip-address/{safe_ip}" target="_blank" rel="noopener noreferrer">{safe_ip}</a></span>'
        else:
            name_html = f'<span class="name" title="{esc(label)}">{esc(label)}</span>'
        out.append(
            f'<li>{name_html}'
            f'<span>{esc(count)}</span>'
            f'<span class="track"><i class="w{step5(r["count"] / biggest)}"></i></span></li>')
    out.append("</ul>")
    return "".join(out)


def recent_html(rows):
    if not rows:
        return '<tr><td colspan="5">No requests in this range yet.</td></tr>'
    out = []
    for r in rows:
        safe_ip = esc(r["ip"])
        ip_cell = f'<a href="https://www.virustotal.com/gui/ip-address/{safe_ip}" target="_blank" rel="noopener noreferrer">{safe_ip}</a>' if r["ip"] else "(unknown)"
        out.append(
            f'<tr><td>{esc(when(r["time"]))}</td>'
            f'<td class="mono">{ip_cell}</td><td>{esc(r["country"] or "—")}</td>'
            f'<td>{esc(r["method"])}</td><td class="mono path">{esc(r["path"])}</td></tr>')
    return "".join(out)


def summary_card_html(rk, totals):
    title = RANGE_TITLES[rk]
    extra = f'<span>POSTs: <strong>{fmt(totals["logins"])}</strong></span>' if totals["logins"] > 0 else ""
    return (
        f'<div class="home-container wide sum-card sum-{rk}"><h3>{esc(title)}</h3>'
        f'<div class="num">{fmt(totals["events"])} <small class="subtitle">requests</small></div>'
        f'<div class="stats-row"><span>Visitors: <strong>{fmt(totals["unique_ips"])}</strong></span>{extra}</div></div>'
    )


def ai_html(ai):
    if not ai:
        return ""

    raw_notes = ai.get("expansion_notes", "")
    if isinstance(raw_notes, list):
        notes_text = " ".join(str(x) for x in raw_notes)
    else:
        notes_text = str(raw_notes)
    notes = f'<p class="subtitle">{esc(notes_text)}</p>' if notes_text else ""

    bait_block = ""
    if ai.get("bait_example"):
        target = f' ({esc(ai["bait_file"])})' if ai.get("bait_file") else ""
        bait_block = (
            f'<div class="bait-wrap">'
            f'<small class="subtitle">Suggested Bait{target}:</small>'
            f'<pre class="bait-box">{esc(ai["bait_example"])}</pre>'
            f'</div>'
        )

    return (
        f'<div class="home-container wide ai-card">'
        f'<h3>AI Threat Summary <small class="subtitle">({esc(ai.get("model", "honeybot"))} · {esc(when(ai.get("generated_at")))} UTC)</small></h3>'
        f'<p class="ai-body">{esc(ai["summary"])}</p>{notes}{bait_block}</div>'
    )


def panel_html(rk, rd):
    cr = rd["creds"]
    creds_block = ""
    if cr["attempts"] > 0:
        creds_block = (
            f'<div class="dashboard-grid">'
            f'<div class="home-container wide"><h3>Wall of Sheep ({fmt(cr["unique_pws"])} unique)</h3>{bars_html(cr["sheep"], "No passwords captured.")}</div>'
            f'<div class="home-container wide"><h3>Usernames Tried ({fmt(cr["unique_users"])} unique)</h3>{bars_html(cr["top_users"], "No usernames captured.")}</div>'
            f'</div>'
        )
    return f"""
<div class="panel panel-{rk}">
  <div class="dashboard-grid">
    <div class="home-container wide"><h3>Busiest Visitors</h3>{bars_html(rd["top_ips"], "No visitors yet.", link_vt=True)}</div>
    <div class="home-container wide"><h3>Most Requested Paths</h3>{bars_html(rd["top_paths"], "No paths yet.")}</div>
  </div>
  {creds_block}
  <div class="home-container wide">
    <h3>Latest Requests</h3>
    <div class="scroll"><table>
      <thead><tr><th>Time (UTC)</th><th>Visitor</th><th>Country</th><th>Method</th><th>Path</th></tr></thead>
      <tbody>{recent_html(rd["recent"])}</tbody>
    </table></div>
  </div>
  <div class="cards-3">
    <div class="home-container wide"><h3>Top Countries</h3>{bars_html(rd["countries"], "No country data.")}</div>
    <div class="home-container wide"><h3>Methods</h3>{bars_html(rd["methods"], "No method data.")}</div>
    <div class="home-container wide"><h3>User Agents</h3>{bars_html(rd["user_agents"], "No user agent data.")}</div>
  </div>
</div>"""


def render_page(d):
    last_24 = d["by_range"]["24h"]["last"]
    sub = f'Last request {esc(when(last_24))} UTC · Built {esc(d["generated"][:16].replace("T", " "))} UTC · Click any IP for VirusTotal'
    note = f'DB: {esc(d["db"])} ({fmt(d["rows_scanned"])} rows scanned). Visitor IPs prefer cf_connecting_ip.'

    radios, labels, summaries, panels = [], [], [], []
    for idx, (rk, label) in enumerate(RANGE_LABELS.items()):
        checked = " checked" if idx == 0 else ""
        radios.append(f'<input class="tab-radio" type="radio" name="rng" id="tab-{rk}"{checked}>')
        labels.append(f'<label for="tab-{rk}">{esc(label)}</label>')
        summaries.append(summary_card_html(rk, d["by_range"][rk]["totals"]))
        panels.append(panel_html(rk, d["by_range"][rk]))

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'">
<title>Beehavior-inator Dashboard</title>
<link rel="stylesheet" href="style.css">
</head>
<body>
<div class="dashboard-content">
{''.join(radios)}
<header class="top">
  <div><h1>Beehavior-inator</h1><p class="subtitle">{sub}</p></div>
  <nav class="ranges">{''.join(labels)}</nav>
</header>
<main>
{''.join(summaries)}
{ai_html(d["ai"])}
{''.join(panels)}
</main>
<footer>{note}</footer>
</div>
</body>
</html>"""


def build(db_path=DEFAULT_DB, out_path=DEFAULT_OUT):
    db = Path(db_path)
    if not db.is_file():
        raise SystemExit(f"Database not found: {db}")

    stats = build_stats(db)
    page = render_page(stats)

    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    tmp.write_text(page, encoding="utf-8")
    tmp.chmod(0o644)
    tmp.replace(out)
    print(f"Wrote {out} ({len(page):,} bytes, {stats['rows_scanned']:,} events scanned)")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Build site/report.html from honeypot.db")
    p.add_argument("--db", default=os.environ.get("BEE_DB", str(DEFAULT_DB)), help="path to SQLite DB")
    p.add_argument("--out", default=os.environ.get("BEE_OUT", str(DEFAULT_OUT)), help="output HTML path")
    args = p.parse_args()
    build(args.db, args.out)
