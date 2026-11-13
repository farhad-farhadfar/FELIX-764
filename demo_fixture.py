#!/usr/bin/env python3
"""Create local-only demo data for panel.py; never starts recon or sends alerts."""

import argparse
import datetime as dt
import json
from pathlib import Path
import time


def populate(base):
    base = Path(base).expanduser().resolve()
    if base.exists() and (not base.is_dir() or any(base.iterdir())):
        raise SystemExit("Choose an empty directory for demo data.")
    now = int(time.time())
    company, scope_dir = "Demo", "WILDCARD.example.test"
    scope = "*.example.test"
    pki = "pki.talk.svc.example.test"
    offline = "offline.example.test"
    live = base / "result" / company / scope_dir

    def write(path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(value, str):
            path.write_text(value, encoding="utf-8")
        else:
            path.write_text(json.dumps(value, indent=2), encoding="utf-8")

    def run_id(stamp):
        return dt.datetime.fromtimestamp(stamp).strftime("%Y-%m-%d_%H-%M-%S")

    def service(host, stamp, ip="54.184.41.43", scheme="http", port="80", status=403):
        return {
            "input": host, "url": f"{scheme}://{host}", "port": port,
            "scheme": scheme, "status_code": status,
            "title": "403 Forbidden" if status == 403 else "Welcome",
            "webserver": "awselb/2.0", "tech": ["Amazon ELB", "Amazon Web Services"],
            "host_ip": ip, "content_length": 118, "cname": [],
            "scanned_at": stamp, "headers": {"content_type": "text/html", "server": "awselb/2.0"},
            "body": '<html><title>403 Forbidden</title><script>window.__unsafe=1</script></html>',
            "body_truncated": False,
        }

    times = [now - 10 * 86400, now - 2 * 86400, now - 3600]
    ips = ["44.246.53.41", "34.208.8.81", "54.184.41.43"]
    snapshots = []
    for i, stamp in enumerate(times):
        run = run_id(stamp)
        hosts = [service(pki, stamp, ips[i]), service(pki, stamp, ips[i], "https", "443")]
        if i < 2:
            hosts.append(service(offline, stamp, "192.0.2.10", status=200))
        snapshots.append(hosts)
        write(live / "httpx_cycles" / run / "httpx_results.json", hosts)
        dns = [
            {"host": pki, "ts": stamp, "run": run, "resolved": True,
             "ips": [ips[i], "35.160.15.215", "52.27.101.233"]},
            {"host": offline, "ts": stamp, "run": run, "resolved": i < 2,
             "ips": ["192.0.2.10"] if i < 2 else []},
        ]
        write(live / "dns_cycles" / run / "dns.json", dns)
        if i == 0:
            # Same run archived twice: history must not duplicate these rows.
            write(base / "archive" / company / scope_dir / run / "httpx_results.json", hosts)
        if i == 2:
            write(live / "dns.json", dns)

    assets = {}
    for host in (pki, offline):
        assets[host] = {
            "host": host, "first_seen": times[0] - 60,
            "last_seen": times[-1], "first_resolved": times[0], "ever_resolved": True,
            "sources": [{"name": "subfinder", "first_seen": times[0] - 60},
                        {"name": "crt.sh", "first_seen": times[0] - 30}],
        }
    write(live / "scope.txt", scope + "\n")
    write(live / "assets.json", assets)
    write(live / "dns_only_stats.json", {"total_observations": 3, "last_cycle_count": 1,
                                           "last_cycle": run_id(times[-1])})
    write(live / "all_subdomains.txt", "\n".join(assets) + "\n")
    write(live / "final_resolved_subdomains.txt", pki + "\n")
    write(live / "ips.txt", "\n".join(ips) + "\n")
    write(live / "cidrs.txt", "192.0.2.0/24\n10.0.0.0/8\n")
    write(live / "httpx_results.json", snapshots[-1])
    cumulative = snapshots[-1] + [snapshots[1][-1]]
    live_urls = {item["url"] for item in snapshots[-1]}
    for item in cumulative:
        item["live"] = item["url"] in live_urls
    write(live / "httpx_results_all.json", cumulative)
    write(live / "httpx_index.jsonl", "\n".join(json.dumps(x) for x in cumulative) + "\n")
    write(live / "httpx_live_urls.txt", "\n".join(sorted(live_urls)) + "\n")
    write(live / "url_httpx.txt", "\n".join(x["url"] for x in cumulative) + "\n")
    write(live / "http_summary.json", {"subdomains": 2, "services": 3,
                                         "statuses": {"2xx": 1, "3xx": 0, "4xx": 2, "5xx": 0},
                                         "last_activity": times[-1]})
    write(live / "status.json", {"state": "stopped", "cycle": 3, "updated": times[-1]})
    events = [
        {"ts": times[-1], "run": run_id(times[-1]), "sev": "INFO", "type": "http_change",
         "title": "HTTP Meaningful Change", "target": f"http://{pki}",
         "detail": "Historical IP-only signal\nStatus\n403\nIP\n34.208.8.81 -> 54.184.41.43"},
        {"ts": times[-1] - 60, "run": run_id(times[-1]), "sev": "LOW", "type": "http_change",
         "title": "HTTP Meaningful Change", "target": f"https://{pki}",
         "detail": "Status\n401 -> 403\nTitle\nUnauthorized -> 403 Forbidden"},
        {"ts": times[1], "run": run_id(times[1]), "sev": "MEDIUM", "type": "new_service",
         "title": "New HTTP Service", "target": f"http://{offline}", "detail": "Status\n200"},
    ]
    write(live / "events.jsonl", "\n".join(json.dumps(x) for x in events) + "\n")
    other = base / "result" / "Other" / "app.other.test"
    other_service = service("app.other.test", times[-1], "198.51.100.30", status=200)
    write(other / "scope.txt", "app.other.test\n")
    write(other / "httpx_results.json", [other_service])
    write(other / "httpx_results_all.json", [other_service])
    write(other / "all_subdomains.txt", "app.other.test\n")
    write(other / "events.jsonl", json.dumps({
        "ts": times[-1], "run": run_id(times[-1]), "sev": "HIGH", "type": "js_changed",
        "title": "JavaScript Changed", "target": "https://app.other.test", "detail": "Demo script changed",
    }) + "\n")
    prefs = {name: {"sev": "INFO", "enabled": True} for name in (
        "new_asset", "new_ip", "new_service", "http_change", "takeover", "js_changed"
    )}
    write(base / "panel_state.json", {"resolved": {}, "first_seen": {}, "prefs": prefs})
    return base


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("base", help="Directory to receive the local demo dataset")
    print(populate(parser.parse_args().base))
