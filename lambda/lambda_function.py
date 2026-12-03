"""
AWS Lambda: Cisco ISE Data Connect -> connected / disconnected devices report.

Queries RADIUS_ACCOUNTING for Start/Stop records in the last N minutes,
keeps each MAC's latest event, and produces the same JSON report as
ise_sessions_last_hour.py (schema ise_sessions_schema.json, version 1.0).

Environment variables
---------------------
ISE_HOST              (required) Data Connect node FQDN/IP
ISE_PORT              default 2484
ISE_SERVICE           default cpm10
ISE_USER              default dataconnect
ISE_SECRET_ID         (required) Secrets Manager secret name/ARN. Value is either
                      the plain password or JSON {"password": "..."}
WINDOW_MINUTES        default 60
CERT_FILE             PEM bundled in the package (default ise_chain.pem)
CERT_S3_URI           optional s3://bucket/key.pem - used instead of CERT_FILE
ISE_INSECURE          "true" to skip TLS verification (lab only)
OUTPUT_BUCKET         optional; if set, the report is written to S3
OUTPUT_PREFIX         default ise-sessions/

Event (all optional)
--------------------
{"minutes": 30}           override WINDOW_MINUTES for this run
{"return_full": true}     return the full report even when written to S3
"""

import json
import logging
import os
import ssl
from datetime import datetime, timedelta, timezone

import boto3
import oracledb

log = logging.getLogger()
log.setLevel(logging.INFO)

SCHEMA_VERSION = "1.0"
WALLET_DIR = "/tmp/ise_dc_wallet"

PREFERRED_COLUMNS = [
    "TIMESTAMP_TIMEZONE", "ACCT_STATUS_TYPE", "CALLING_STATION_ID", "USERNAME",
    "FRAMED_IP_ADDRESS", "NAS_IP_ADDRESS", "DEVICE_NAME", "NAS_PORT_ID",
    "ACCT_SESSION_ID", "ACCT_SESSION_TIME", "ACCT_TERMINATE_CAUSE",
]
JSON_KEYS = {
    "TIMESTAMP_TIMEZONE": "timestamp",
    "CALLING_STATION_ID": "mac_address",
    "USERNAME": "username",
    "FRAMED_IP_ADDRESS": "endpoint_ip",
    "NAS_IP_ADDRESS": "nas_ip",
    "DEVICE_NAME": "network_device_name",
    "NAS_PORT_ID": "nas_port_id",
    "ACCT_SESSION_ID": "session_id",
    "ACCT_SESSION_TIME": "session_time_seconds",
    "ACCT_TERMINATE_CAUSE": "terminate_cause",
}

# Cached across warm invocations
_password = None
_wallet_ready = False
_s3 = None


def s3():
    global _s3
    if _s3 is None:
        _s3 = boto3.client("s3")
    return _s3


def env(name, default=None, required=False):
    val = os.environ.get(name, default)
    if required and not val:
        raise RuntimeError(f"Missing required environment variable {name}")
    return val


def get_password():
    global _password
    if _password is None:
        raw = boto3.client("secretsmanager").get_secret_value(
            SecretId=env("ISE_SECRET_ID", required=True))["SecretString"]
        try:
            _password = json.loads(raw)["password"]
        except (ValueError, KeyError, TypeError):
            _password = raw
    return _password


def prepare_wallet():
    """python-oracledb thin mode reads <wallet_location>/ewallet.pem. /tmp is the only writable dir."""
    global _wallet_ready
    if _wallet_ready:
        return WALLET_DIR
    os.makedirs(WALLET_DIR, exist_ok=True)
    target = os.path.join(WALLET_DIR, "ewallet.pem")
    uri = env("CERT_S3_URI")
    if uri:
        bucket, key = uri.replace("s3://", "", 1).split("/", 1)
        s3().download_file(bucket, key, target)
    else:
        src = os.path.join(os.path.dirname(__file__), env("CERT_FILE", "ise_chain.pem"))
        with open(src, "rb") as f_in, open(target, "wb") as f_out:
            f_out.write(f_in.read())
    _wallet_ready = True
    return WALLET_DIR


def connect():
    params = dict(
        user=env("ISE_USER", "dataconnect"),
        password=get_password(),
        host=env("ISE_HOST", required=True),
        port=int(env("ISE_PORT", "2484")),
        service_name=env("ISE_SERVICE", "cpm10"),
        protocol="tcps",
        ssl_server_dn_match=False,
        tcp_connect_timeout=15,
    )
    if env("ISE_INSECURE", "false").lower() == "true":
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        params["ssl_context"] = ctx
    else:
        params["wallet_location"] = prepare_wallet()
    return oracledb.connect(**params)


def available_columns(cur):
    cur.execute("SELECT * FROM RADIUS_ACCOUNTING WHERE 1 = 0")
    existing = {d[0].upper() for d in cur.description}
    cols = [c for c in PREFERRED_COLUMNS if c in existing]
    for required in ("TIMESTAMP_TIMEZONE", "ACCT_STATUS_TYPE", "CALLING_STATION_ID"):
        if required not in cols:
            raise RuntimeError(f"RADIUS_ACCOUNTING has no {required} column on this ISE version")
    return cols


def fetch_events(cur, cols, minutes):
    cur.execute(f"""
        SELECT {", ".join(cols)}
          FROM RADIUS_ACCOUNTING
         WHERE TIMESTAMP_TIMEZONE >= SYSTIMESTAMP - NUMTODSINTERVAL(:mins, 'MINUTE')
           AND UPPER(ACCT_STATUS_TYPE) IN ('START', 'STOP')
         ORDER BY TIMESTAMP_TIMEZONE ASC
    """, mins=minutes)
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def classify(events):
    latest = {}
    for ev in events:  # oldest -> newest
        latest[(ev.get("CALLING_STATION_ID") or "UNKNOWN").upper()] = ev
    connected, disconnected = [], []
    for ev in latest.values():
        (connected if ev["ACCT_STATUS_TYPE"].upper() == "START" else disconnected).append(ev)
    key = lambda e: e["TIMESTAMP_TIMEZONE"]
    return sorted(connected, key=key, reverse=True), sorted(disconnected, key=key, reverse=True)


def to_iso(v):
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.isoformat()
    return v


def device_json(ev, status):
    out = {"status": status}
    for col, key in JSON_KEYS.items():
        val = ev.get(col)
        if col == "TIMESTAMP_TIMEZONE":
            val = to_iso(val)
        elif col == "CALLING_STATION_ID" and val:
            val = val.upper()
        elif col == "ACCT_SESSION_TIME" and val not in (None, ""):
            try:
                val = int(val)
            except (TypeError, ValueError):
                val = None
        elif val is not None:
            val = str(val)
        out[key] = val if val != "" else None
    return out


def build_report(host, minutes, events, connected, disconnected):
    end = datetime.now(timezone.utc)
    return {
        "schema_version": SCHEMA_VERSION,
        "source": {"ise_host": host, "view": "RADIUS_ACCOUNTING"},
        "generated_at": end.isoformat(),
        "window": {
            "minutes": minutes,
            "start": (end - timedelta(minutes=minutes)).isoformat(),
            "end": end.isoformat(),
        },
        "summary": {
            "start_stop_records": len(events),
            "unique_devices": len(connected) + len(disconnected),
            "connected": len(connected),
            "disconnected": len(disconnected),
        },
        "connected": [device_json(e, "connected") for e in connected],
        "disconnected": [device_json(e, "disconnected") for e in disconnected],
    }


def write_to_s3(report):
    bucket = env("OUTPUT_BUCKET")
    if not bucket:
        return None
    prefix = env("OUTPUT_PREFIX", "ise-sessions/")
    if prefix and not prefix.endswith("/"):
        prefix += "/"
    ts = datetime.fromisoformat(report["generated_at"])
    key = f"{prefix}{ts:%Y/%m/%d}/ise_sessions_{ts:%Y%m%dT%H%M%SZ}.json"
    s3().put_object(Bucket=bucket, Key=key,
                    Body=json.dumps(report, indent=2).encode(),
                    ContentType="application/json")
    return f"s3://{bucket}/{key}"


def lambda_handler(event, context):
    event = event if isinstance(event, dict) else {}
    minutes = int(event.get("minutes") or env("WINDOW_MINUTES", "60"))
    host = env("ISE_HOST", required=True)

    with connect() as conn, conn.cursor() as cur:
        cols = available_columns(cur)
        events = fetch_events(cur, cols, minutes)

    connected, disconnected = classify(events)
    report = build_report(host, minutes, events, connected, disconnected)
    location = write_to_s3(report)
    log.info(json.dumps({"summary": report["summary"], "s3": location}))

    # Lambda responses are capped at 6 MB; return just the summary when the report is in S3.
    if location and not event.get("return_full"):
        return {"summary": report["summary"], "generated_at": report["generated_at"],
                "window": report["window"], "s3_uri": location}
    return report
