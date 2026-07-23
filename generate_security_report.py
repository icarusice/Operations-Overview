import json
import os
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from parse_auth_log import parse_auth_log


load_dotenv()

DEFAULT_MODEL = os.getenv("OPENAI_REPORT_MODEL", "gpt-5")

REPORT_INSTRUCTIONS = (
    "\u4f60\u662f\u8d44\u6df1 Linux \u5b89\u5168\u8fd0\u7ef4\u5de5\u7a0b\u5e08\uff0c"
    "\u53ea\u8f93\u51fa\u6700\u7ec8\u65e5\u62a5\u6b63\u6587\u3002"
)

REPORT_PROMPT_TEMPLATE = (
    "\u8bf7\u6839\u636e\u4ee5\u4e0b SSH \u65e5\u5fd7\u5206\u6790\u7ed3\u679c\uff0c"
    "\u751f\u6210\u4e00\u4efd\u4e2d\u6587\u4e13\u4e1a\u8fd0\u7ef4\u65e5\u62a5\u3002\n"
    "\u786c\u6027\u8981\u6c42\uff1a200 \u5b57\u4ee5\u5185\uff1b"
    "\u5fc5\u987b\u5305\u542b\u653b\u51fb\u6b21\u6570\u3001\u662f\u5426\u5f02\u5e38\u3001"
    "\u662f\u5426\u5efa\u8bae\u5c01\u7981\u3001\u662f\u5426\u5efa\u8bae\u4fee\u6539\u914d\u7f6e\uff1b"
    "\u8bed\u6c14\u4e13\u4e1a\u3001\u7b80\u6d01\u3001\u50cf\u5b89\u5168\u8fd0\u7ef4\u65e5\u62a5\uff1b"
    "\u4e0d\u8981\u4f7f\u7528 Markdown\u3002\n"
    "\u5206\u6790\u6570\u636e\uff1a{context_json}"
)


def calculate_attack_count(analysis_result: dict[str, Any]) -> int:
    """Use failed SSH logins as the primary attack count for the daily report."""
    return int(analysis_result.get("failed_count") or 0)


def judge_abnormal(analysis_result: dict[str, Any]) -> bool:
    """Decide whether the SSH activity looks abnormal."""
    failed_count = int(analysis_result.get("failed_count") or 0)
    invalid_user_count = int(analysis_result.get("invalid_user_count") or 0)
    top_ips = analysis_result.get("top_ips") or []

    return failed_count >= 10 or invalid_user_count >= 3 or len(top_ips) >= 5


def should_block_ip(analysis_result: dict[str, Any]) -> bool:
    """Decide whether high-frequency source IPs should be blocked."""
    top_ips = analysis_result.get("top_ips") or []
    if not top_ips:
        return False

    first_ip = top_ips[0]
    if isinstance(first_ip, dict):
        top_count = int(first_ip.get("count") or 0)
    else:
        top_count = int(first_ip[1] or 0)

    return top_count >= 5 or judge_abnormal(analysis_result)


def should_harden_ssh_config(analysis_result: dict[str, Any]) -> bool:
    """Decide whether SSH configuration hardening is recommended."""
    failed_count = int(analysis_result.get("failed_count") or 0)
    invalid_user_count = int(analysis_result.get("invalid_user_count") or 0)

    return failed_count >= 10 or invalid_user_count > 0


def build_report_context(analysis_result: dict[str, Any]) -> dict[str, Any]:
    """Build a compact context payload for the OpenAI API."""
    return {
        "attack_count": calculate_attack_count(analysis_result),
        "failed_count": analysis_result.get("failed_count", 0),
        "accepted_count": analysis_result.get("accepted_count", 0),
        "invalid_user_count": analysis_result.get("invalid_user_count", 0),
        "top_ips": analysis_result.get("top_ips", [])[:10],
        "top_users": analysis_result.get("top_users", [])[:10],
        "top_attack_countries": analysis_result.get("top_attack_countries", [])[:10],
        "top_attack_cities": analysis_result.get("top_attack_cities", [])[:10],
        "top_attack_asn_orgs": analysis_result.get("top_attack_asn_orgs", [])[:10],
        "latest_login": analysis_result.get("latest_login"),
        "is_abnormal": judge_abnormal(analysis_result),
        "suggest_block": should_block_ip(analysis_result),
        "suggest_config_change": should_harden_ssh_config(analysis_result),
    }


def build_report_prompt(report_context: dict[str, Any]) -> str:
    """Build the prompt used to generate the daily operations report."""
    context_json = json.dumps(report_context, ensure_ascii=False)
    return REPORT_PROMPT_TEMPLATE.format(context_json=context_json)


def generate_daily_security_report(
    analysis_result: dict[str, Any],
    model: str = DEFAULT_MODEL,
    client: Any | None = None,
) -> str:
    """Call an OpenAI-compatible Chat Completions API to generate the report."""
    report_context = build_report_context(analysis_result)
    prompt = build_report_prompt(report_context)

    if client is None:
        from openai import OpenAI

        openai_client = OpenAI(
            api_key=os.getenv("DASHSCOPE_API_KEY") or os.getenv("OPENAI_API_KEY"),
            base_url=os.getenv("OPENAI_BASE_URL") or None,
        )
    else:
        openai_client = client

    response = openai_client.chat.completions.create(
        model=model,
        messages=[
            {"role": "system", "content": REPORT_INSTRUCTIONS},
            {"role": "user", "content": prompt},
        ],
        max_tokens=220,
        temperature=0.2,
    )

    return response.choices[0].message.content.strip()

def generate_report_from_auth_log(
    auth_log_path: str | Path,
    geoip_city_db_path: str | Path | None = None,
    geoip_asn_db_path: str | Path | None = None,
    model: str = DEFAULT_MODEL,
) -> str:
    """Parse auth.log, then call the OpenAI API to generate the SSH report."""
    analysis_result = parse_auth_log(
        auth_log_path,
        geoip_city_db_path=geoip_city_db_path,
        geoip_asn_db_path=geoip_asn_db_path,
    )
    return generate_daily_security_report(analysis_result, model=model)


if __name__ == "__main__":
    log_path = os.getenv("AUTH_LOG_PATH", "logs/auth.log")
    city_db = os.getenv("GEOLITE2_CITY_DB_PATH")
    asn_db = os.getenv("GEOLITE2_ASN_DB_PATH")
    print(generate_report_from_auth_log(log_path, city_db, asn_db))