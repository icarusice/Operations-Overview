import os
from pathlib import Path

from flask import Blueprint, current_app, render_template

from parse_auth_log import parse_auth_log

main_bp = Blueprint("main", __name__)
DASHBOARD_CACHE = {"mtime": None, "data": None}


@main_bp.get("/")
def dashboard():
    auth_log_path = os.getenv("AUTH_LOG_PATH") or current_app.config.get("AUTH_LOG_PATH")
    if auth_log_path == "/var/log/auth.log":
        auth_log_path = "logs/auth.log"

    dashboard_data = _load_dashboard_data(auth_log_path)
    return render_template("dashboard.html", data=dashboard_data)


def _load_dashboard_data(auth_log_path):
    path = Path(auth_log_path)
    if not path.exists():
        return _empty_dashboard_data()

    mtime = path.stat().st_mtime
    if DASHBOARD_CACHE["mtime"] == mtime and DASHBOARD_CACHE["data"] is not None:
        return DASHBOARD_CACHE["data"]

    result = parse_auth_log(
        path,
        top_limit=10,
        geoip_city_db_path=os.getenv("GEOLITE2_CITY_DB_PATH"),
        geoip_asn_db_path=os.getenv("GEOLITE2_ASN_DB_PATH"),
    )
    data = _normalize_dashboard_data(result)
    DASHBOARD_CACHE["mtime"] = mtime
    DASHBOARD_CACHE["data"] = data
    return data


def _normalize_dashboard_data(result):
    timeline = result.get("attack_timeline", [])
    countries = result.get("top_attack_countries", [])

    return {
        "failed_count": result.get("failed_count", 0),
        "accepted_count": result.get("accepted_count", 0),
        "invalid_user_count": result.get("invalid_user_count", 0),
        "top_ips": _format_top_pairs(result.get("top_ips", [])[:5]),
        "top_users": _format_top_pairs(result.get("top_users", [])[:5]),
        "latest_login": result.get("latest_login"),
        "timeline_labels": [item["time"] for item in timeline],
        "timeline_failed": [item["failed_count"] for item in timeline],
        "timeline_accepted": [item["accepted_count"] for item in timeline],
        "country_labels": [item["name"] for item in countries[:5]],
        "country_values": [item["count"] for item in countries[:5]],
    }


def _format_top_pairs(items):
    formatted = []
    for item in items:
        if isinstance(item, dict):
            formatted.append({"name": item.get("name"), "count": item.get("count", 0)})
        else:
            formatted.append({"name": item[0], "count": item[1]})
    return formatted


def _empty_dashboard_data():
    return {
        "failed_count": 0,
        "accepted_count": 0,
        "invalid_user_count": 0,
        "top_ips": [],
        "top_users": [],
        "latest_login": None,
        "timeline_labels": [],
        "timeline_failed": [],
        "timeline_accepted": [],
        "country_labels": [],
        "country_values": [],
    }