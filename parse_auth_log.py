import ipaddress
import re
from collections import Counter, defaultdict
from contextlib import suppress
from datetime import datetime
from pathlib import Path
from typing import Any


# Ubuntu auth.log 默认不带年份，解析时补当前年份；也支持调用方显式传入年份。
DEFAULT_YEAR = datetime.now().year

# 常见 IPv4 / IPv6 地址匹配，用于从 sshd 日志中提取来源地址。
IP_PATTERN = r"(?P<ip>(?:\d{1,3}\.){3}\d{1,3}|[0-9a-fA-F:]{2,})"

# syslog 标准前缀示例：Jul  3 10:21:15 hostname sshd[1234]: message
SYSLOG_PATTERN = re.compile(
    r"^(?P<month>\w{3})\s+(?P<day>\d{1,2})\s+"
    r"(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)
ISO_SYSLOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<process>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s+"
    r"(?P<message>.*)$"
)

FAILED_PASSWORD_PATTERN = re.compile(
    rf"Failed password for (?:invalid user )?(?P<user>\S+) from {IP_PATTERN}",
    re.IGNORECASE,
)
ACCEPTED_PASSWORD_PATTERN = re.compile(
    rf"Accepted password for (?P<user>\S+) from {IP_PATTERN}",
    re.IGNORECASE,
)
INVALID_USER_PATTERN = re.compile(
    rf"Invalid user (?P<user>\S+) from {IP_PATTERN}",
    re.IGNORECASE,
)
SUDO_PATTERN = re.compile(r"(?P<user>\S+)\s*:\s+TTY=.*COMMAND=(?P<command>.+)$")


class GeoIPResolver:
    """使用 GeoLite2 City / ASN 数据库解析 IP 地理位置。"""

    def __init__(
        self,
        city_db_path: str | Path | None = None,
        asn_db_path: str | Path | None = None,
    ) -> None:
        self.city_reader = self._open_reader(city_db_path)
        self.asn_reader = self._open_reader(asn_db_path)
        self._cache: dict[str, dict[str, str | None]] = {}

    @staticmethod
    def _open_reader(db_path: str | Path | None) -> Any | None:
        """按需打开 mmdb 数据库；未安装 geoip2 或文件缺失时返回 None。"""
        if not db_path:
            return None

        path = Path(db_path)
        if not path.exists():
            return None

        try:
            import geoip2.database
        except ImportError:
            return None

        return geoip2.database.Reader(str(path))

    @staticmethod
    def _is_public_ip(ip: str) -> bool:
        """只对公网 IP 做地理位置查询。"""
        with suppress(ValueError):
            ip_obj = ipaddress.ip_address(ip)
            return not (
                ip_obj.is_private
                or ip_obj.is_loopback
                or ip_obj.is_link_local
                or ip_obj.is_multicast
                or ip_obj.is_reserved
                or ip_obj.is_unspecified
            )
        return False

    def lookup(self, ip: str | None) -> dict[str, str | None]:
        """查询 IP 的国家、城市和来源运营商。"""
        empty_result = {"country": None, "city": None, "asn_org": None}
        if not ip or not self._is_public_ip(ip):
            return empty_result

        if ip in self._cache:
            return self._cache[ip]

        result = empty_result.copy()

        if self.city_reader:
            with suppress(Exception):
                city = self.city_reader.city(ip)
                result["country"] = city.country.name or city.registered_country.name
                result["city"] = city.city.name

        if self.asn_reader:
            with suppress(Exception):
                asn = self.asn_reader.asn(ip)
                result["asn_org"] = asn.autonomous_system_organization

        self._cache[ip] = result
        return result

    def close(self) -> None:
        """关闭 GeoLite2 数据库句柄。"""
        if self.city_reader:
            self.city_reader.close()
        if self.asn_reader:
            self.asn_reader.close()


class NullGeoIPResolver:
    """未配置 GeoLite2 时使用的空解析器。"""

    @staticmethod
    def lookup(ip: str | None) -> dict[str, str | None]:
        return {"country": None, "city": None, "asn_org": None}

    @staticmethod
    def close() -> None:
        return None


def read_auth_log(file_path: str | Path) -> list[str]:
    """读取 auth.log 文件，返回所有日志行。"""
    path = Path(file_path)
    if not path.exists():
        raise FileNotFoundError(f"auth.log 文件不存在: {path}")

    return path.read_text(encoding="utf-8", errors="ignore").splitlines()


def parse_syslog_line(line: str, year: int = DEFAULT_YEAR) -> dict[str, Any] | None:
    """解析 syslog 通用前缀，失败时返回 None。"""
    iso_match = ISO_SYSLOG_PATTERN.match(line)
    if iso_match:
        try:
            timestamp = datetime.fromisoformat(iso_match.group("timestamp"))
        except ValueError:
            timestamp = None

        return {
            "timestamp": timestamp,
            "host": iso_match.group("host"),
            "process": iso_match.group("process"),
            "pid": iso_match.group("pid"),
            "message": iso_match.group("message"),
            "raw": line,
        }

    match = SYSLOG_PATTERN.match(line)
    if not match:
        return None

    timestamp_text = f"{year} {match.group('month')} {match.group('day')} {match.group('time')}"
    try:
        timestamp = datetime.strptime(timestamp_text, "%Y %b %d %H:%M:%S")
    except ValueError:
        timestamp = None

    return {
        "timestamp": timestamp,
        "host": match.group("host"),
        "process": match.group("process"),
        "pid": match.group("pid"),
        "message": match.group("message"),
        "raw": line,
    }


def parse_ssh_event(parsed_line: dict[str, Any]) -> dict[str, Any] | None:
    """解析 sshd 相关事件：失败登录、成功登录、非法用户。"""
    if parsed_line["process"] != "sshd":
        return None

    message = parsed_line["message"]

    failed_match = FAILED_PASSWORD_PATTERN.search(message)
    if failed_match:
        return {
            "type": "failed_password",
            "timestamp": parsed_line["timestamp"],
            "user": failed_match.group("user"),
            "ip": failed_match.group("ip"),
            # Failed password for invalid user 同时属于失败登录和非法用户尝试。
            "is_invalid_user": "invalid user" in message.lower(),
            "raw": parsed_line["raw"],
        }

    accepted_match = ACCEPTED_PASSWORD_PATTERN.search(message)
    if accepted_match:
        return {
            "type": "accepted_password",
            "timestamp": parsed_line["timestamp"],
            "user": accepted_match.group("user"),
            "ip": accepted_match.group("ip"),
            "is_invalid_user": False,
            "raw": parsed_line["raw"],
        }

    invalid_match = INVALID_USER_PATTERN.search(message)
    if invalid_match:
        return {
            "type": "invalid_user",
            "timestamp": parsed_line["timestamp"],
            "user": invalid_match.group("user"),
            "ip": invalid_match.group("ip"),
            "is_invalid_user": True,
            "raw": parsed_line["raw"],
        }

    return None


def parse_sudo_event(parsed_line: dict[str, Any]) -> dict[str, Any] | None:
    """解析 sudo 命令执行记录。"""
    if parsed_line["process"] != "sudo":
        return None

    match = SUDO_PATTERN.search(parsed_line["message"])
    return {
        "type": "sudo",
        "timestamp": parsed_line["timestamp"],
        "user": match.group("user") if match else None,
        "ip": None,
        "command": match.group("command") if match else None,
        "is_invalid_user": False,
        "raw": parsed_line["raw"],
    }


def parse_auth_line(line: str, year: int = DEFAULT_YEAR) -> dict[str, Any] | None:
    """解析单行 auth.log，并返回标准事件结构。"""
    parsed_line = parse_syslog_line(line, year=year)
    if not parsed_line:
        return None

    return parse_ssh_event(parsed_line) or parse_sudo_event(parsed_line)


def enrich_events_with_geoip(
    events: list[dict[str, Any]],
    geoip_resolver: GeoIPResolver | NullGeoIPResolver,
) -> list[dict[str, Any]]:
    """为带 IP 的事件补充国家、城市和运营商信息。"""
    for event in events:
        geo_info = geoip_resolver.lookup(event.get("ip"))
        event.update(geo_info)
    return events


def is_attack_event(event: dict[str, Any]) -> bool:
    """攻击来源统计只统计失败登录和非法用户尝试。"""
    return event["type"] in {"failed_password", "invalid_user"} or bool(event.get("is_invalid_user"))


def build_attack_timeline(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """按小时聚合攻击和登录趋势，供 Chart.js 直接消费。"""
    timeline: dict[str, Counter[str]] = defaultdict(Counter)

    for event in events:
        timestamp = event.get("timestamp")
        if not timestamp:
            continue

        bucket = timestamp.strftime("%Y-%m-%d %H:00")
        timeline[bucket][event["type"]] += 1
        if event.get("is_invalid_user") and event["type"] != "invalid_user":
            timeline[bucket]["invalid_user"] += 1

    return [
        {
            "time": time_bucket,
            "failed_count": counts.get("failed_password", 0),
            "accepted_count": counts.get("accepted_password", 0),
            "invalid_user_count": counts.get("invalid_user", 0),
            "sudo_count": counts.get("sudo", 0),
        }
        for time_bucket, counts in sorted(timeline.items())
    ]


def find_latest_login(events: list[dict[str, Any]]) -> dict[str, Any] | None:
    """查找最近一次成功 SSH 登录。"""
    accepted_events = [
        event
        for event in events
        if event["type"] == "accepted_password" and event.get("timestamp")
    ]
    if not accepted_events:
        return None

    latest = max(accepted_events, key=lambda event: event["timestamp"])
    return {
        "time": latest["timestamp"].isoformat(sep=" "),
        "user": latest.get("user"),
        "ip": latest.get("ip"),
        "country": latest.get("country"),
        "city": latest.get("city"),
        "asn_org": latest.get("asn_org"),
    }


def format_top_counter(counter: Counter[str], limit: int) -> list[dict[str, Any]]:
    """把 Counter 转成更适合 JSON / Dashboard 使用的结构。"""
    return [
        {"name": name, "count": count}
        for name, count in counter.most_common(limit)
    ]


def summarize_geo_attacks(events: list[dict[str, Any]], top_limit: int = 10) -> dict[str, list[dict[str, Any]]]:
    """统计攻击来源的国家、城市和运营商。"""
    attack_events = [event for event in events if is_attack_event(event)]

    country_counter = Counter(
        event["country"] for event in attack_events if event.get("country")
    )
    city_counter = Counter(
        event["city"] for event in attack_events if event.get("city")
    )
    asn_counter = Counter(
        event["asn_org"] for event in attack_events if event.get("asn_org")
    )

    return {
        "top_attack_countries": format_top_counter(country_counter, top_limit),
        "top_attack_cities": format_top_counter(city_counter, top_limit),
        "top_attack_asn_orgs": format_top_counter(asn_counter, top_limit),
    }


def summarize_events(events: list[dict[str, Any]], top_limit: int = 10) -> dict[str, Any]:
    """汇总事件统计，输出 Dashboard 所需 dict。"""
    failed_events = [event for event in events if event["type"] == "failed_password"]
    accepted_events = [event for event in events if event["type"] == "accepted_password"]
    invalid_user_count = sum(1 for event in events if event.get("is_invalid_user"))

    ip_counter = Counter(event["ip"] for event in events if event.get("ip"))
    user_counter = Counter(event["user"] for event in events if event.get("user"))

    result = {
        "failed_count": len(failed_events),
        "accepted_count": len(accepted_events),
        "invalid_user_count": invalid_user_count,
        "top_ips": ip_counter.most_common(top_limit),
        "top_users": user_counter.most_common(top_limit),
        "latest_login": find_latest_login(events),
        "attack_timeline": build_attack_timeline(events),
    }
    result.update(summarize_geo_attacks(events, top_limit=top_limit))
    return result


def parse_auth_log(
    file_path: str | Path,
    top_limit: int = 10,
    year: int = DEFAULT_YEAR,
    geoip_city_db_path: str | Path | None = None,
    geoip_asn_db_path: str | Path | None = None,
) -> dict[str, Any]:
    """读取并解析 Ubuntu auth.log，返回安全分析结果。"""
    lines = read_auth_log(file_path)
    events = []

    for line in lines:
        event = parse_auth_line(line, year=year)
        if event:
            events.append(event)

    geoip_resolver = GeoIPResolver(
        city_db_path=geoip_city_db_path,
        asn_db_path=geoip_asn_db_path,
    )
    try:
        enrich_events_with_geoip(events, geoip_resolver)
        return summarize_events(events, top_limit=top_limit)
    finally:
        geoip_resolver.close()