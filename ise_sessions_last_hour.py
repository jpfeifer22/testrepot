#!/usr/bin/env python3
"""
ise_sessions_last_hour.py

Connects to Cisco ISE Data Connect and lists
devices that connected (RADIUS Accounting-Start) and disconnected
(RADIUS Accounting-Stop) during the last N minutes (default 60).

Requirements:
    pip install oracledb

ISE setup:
    Administration > System > Settings > Data Connect  -> enable, set password.
    Export the ISE Admin certificate (the one Data Connect presents) as PEM.

Usage examples:
    export ISE_DC_PASSWORD='YourDataConnectPassword'
    python3 ise_sessions_last_hour.py --host ise-mnt.example.com --cert ise_admin.pem
    python3 ise_sessions_last_hour.py --host 10.1.1.10 --insecure --minutes 30 --csv out
    python3 ise_sessions_last_hour.py --host 10.1.1.10 --insecure --json report.json
    python3 ise_sessions_last_hour.py --host 10.1.1.10 --insecure --json -     # JSON to stdout
"""

import argparse
import csv
import getpass
import json
import os
import ssl
import sys
import tempfile
from datetime import datetime, timedelta, timezone

try:
    import oracledb
except ImportError:
    sys.exit("Missing dependency: pip install oracledb")

# Columns we'd like to show, in order. Only those that exist in your ISE
# version's RADIUS_ACCOUNTING view are used.
PREFERRED_COLUMNS = [
    "TIMESTAMP_TIMEZONE",
    "ACCT_STATUS_TYPE",
    "CALLING_STATION_ID",     # endpoint MAC
    "USERNAME",
    "FRAMED_IP_ADDRESS",      # endpoint IP
    "NAS_IP_ADDRESS",         # switch / WLC IP
    "DEVICE_NAME",            # network device name (if present)
    "NAS_PORT_ID",            # switch port (if present)
    "ACCT_SESSION_ID",
    "ACCT_SESSION_TIME",      # seconds (on Stop)
    "ACCT_TERMINATE_CAUSE",   # reason (on Stop)
]

# ISE column -> JSON key (see ise_sessions_schema.json)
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
SCHEMA_VERSION = "1.0"


def parse_args():
    p = argparse.ArgumentParser(description="ISE Data Connect: connected/disconnected devices")
    p.add_argument("--host", required=True, help="ISE MnT (primary monitoring) node FQDN/IP")
    p.add_argument("--port", type=int, default=2484, help="Data Connect port (default 2484)")
    p.add_argument("--service", default="cpm10", help="Oracle service name (default cpm10)")
    p.add_argument("--user", default="dataconnect", help="Data Connect user (default dataconnect)")
    p.add_argument("--minutes", type=int, default=60, help="Look-back window in minutes (default 60)")
    p.add_argument("--cert", help="PEM file of the ISE certificate (or its CA) to trust")
    p.add_argument("--insecure", action="store_true",
                   help="Skip TLS certificate verification (lab use only)")
    p.add_argument("--csv", metavar="PREFIX",
                   help="Write PREFIX_connected.csv and PREFIX_disconnected.csv")
    p.add_argument("--json", metavar="PATH",
                   help="Write JSON report to PATH ('-' = stdout, suppresses tables)")
    return p.parse_args()


def get_password():
    pw = os.environ.get("ISE_DC_PASSWORD")
    return pw if pw else getpass.getpass("Data Connect password: ")


def connect(args, password):
    params = dict(
        user=args.user,
        password=password,
        host=args.host,
        port=args.port,
        service_name=args.service,
        protocol="tcps",
        ssl_server_dn_match=False,   # ISE cert CN rarely matches what Oracle expects
        tcp_connect_timeout=15,
    )

    if args.insecure:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        params["ssl_context"] = ctx
    elif args.cert:
        # python-oracledb thin mode reads a PEM wallet named ewallet.pem from a directory
        wallet_dir = tempfile.mkdtemp(prefix="ise_dc_wallet_")
        with open(args.cert, "rb") as src, open(os.path.join(wallet_dir, "ewallet.pem"), "wb") as dst:
            dst.write(src.read())
        params["wallet_location"] = wallet_dir
    else:
        sys.exit("Provide --cert <ise_cert.pem> or --insecure")

    return oracledb.connect(**params)


def available_columns(cur):
    cur.execute("SELECT * FROM RADIUS_ACCOUNTING WHERE 1 = 0")
    existing = {d[0].upper() for d in cur.description}
    cols = [c for c in PREFERRED_COLUMNS if c in existing]
    for required in ("TIMESTAMP_TIMEZONE", "ACCT_STATUS_TYPE", "CALLING_STATION_ID"):
        if required not in cols:
            sys.exit(f"RADIUS_ACCOUNTING view has no {required} column on this ISE version")
    return cols


def fetch_events(cur, cols, minutes):
    sql = f"""
        SELECT {", ".join(cols)}
          FROM RADIUS_ACCOUNTING
         WHERE TIMESTAMP_TIMEZONE >= SYSTIMESTAMP - NUMTODSINTERVAL(:mins, 'MINUTE')
           AND UPPER(ACCT_STATUS_TYPE) IN ('START', 'STOP')
         ORDER BY TIMESTAMP_TIMEZONE ASC
    """
    cur.execute(sql, mins=minutes)
    return [dict(zip(cols, row)) for row in cur.fetchall()]


def classify(events):
    """Keep the latest Start/Stop per endpoint MAC and bucket by that final state."""
    latest = {}
    for ev in events:  # ordered oldest -> newest, so later events overwrite
        mac = (ev.get("CALLING_STATION_ID") or "UNKNOWN").upper()
        latest[mac] = ev
    connected, disconnected = [], []
    for ev in latest.values():
        (connected if ev["ACCT_STATUS_TYPE"].upper() == "START" else disconnected).append(ev)
    key = lambda e: e["TIMESTAMP_TIMEZONE"]
    return sorted(connected, key=key, reverse=True), sorted(disconnected, key=key, reverse=True)


def fmt(v):
    if v is None:
        return ""
    if isinstance(v, datetime):
        return v.strftime("%Y-%m-%d %H:%M:%S %Z").strip()
    return str(v)


def print_table(title, rows, cols):
    print(f"\n=== {title}: {len(rows)} ===")
    if not rows:
        return
    show = [c for c in cols if c != "ACCT_STATUS_TYPE"]
    widths = {c: max(len(c), *(len(fmt(r[c])) for r in rows)) for c in show}
    print("  ".join(c.ljust(widths[c]) for c in show))
    print("  ".join("-" * widths[c] for c in show))
    for r in rows:
        print("  ".join(fmt(r[c]).ljust(widths[c]) for c in show))


def write_csv(path, rows, cols):
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for r in rows:
            w.writerow([fmt(r[c]) for c in cols])
    print(f"Wrote {path}")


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


def build_report(args, events, connected, disconnected):
    end = datetime.now(timezone.utc)
    return {
        "schema_version": SCHEMA_VERSION,
        "source": {"ise_host": args.host, "view": "RADIUS_ACCOUNTING"},
        "generated_at": end.isoformat(),
        "window": {
            "minutes": args.minutes,
            "start": (end - timedelta(minutes=args.minutes)).isoformat(),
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


def main():
    args = parse_args()
    password = get_password()

    try:
        with connect(args, password) as conn, conn.cursor() as cur:
            cols = available_columns(cur)
            events = fetch_events(cur, cols, args.minutes)
    except oracledb.Error as e:
        sys.exit(f"Data Connect error: {e}")

    connected, disconnected = classify(events)

    if args.json:
        doc = json.dumps(build_report(args, events, connected, disconnected), indent=2)
        if args.json == "-":
            print(doc)
            return
        with open(args.json, "w") as f:
            f.write(doc + "\n")
        print(f"Wrote {args.json}")

    print(f"ISE {args.host} - last {args.minutes} min - {len(events)} Start/Stop records")
    print_table("CONNECTED (latest event = Start)", connected, cols)
    print_table("DISCONNECTED (latest event = Stop)", disconnected, cols)

    if args.csv:
        write_csv(f"{args.csv}_connected.csv", connected, cols)
        write_csv(f"{args.csv}_disconnected.csv", disconnected, cols)


if __name__ == "__main__":
    main()
