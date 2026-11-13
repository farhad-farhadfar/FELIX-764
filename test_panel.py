"""Regression tests for retained DNS/HTTP history and dashboard read APIs."""
import copy
import http.client
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

import panel


class PanelHistoryTests(unittest.TestCase):
    company = "acme"
    scope_dir = "WILDCARD.example.com"
    scope = "*.example.com"
    host = "app.example.com"
    runs = ("2026-11-10_18-35-00", "2026-11-11_18-45-00", "2026-11-12_18-55-00")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.result = self.base / "result" / self.company / self.scope_dir
        self.result.mkdir(parents=True)
        (self.result / "scope.txt").write_text(self.scope + "\n")
        self.patches = [
            mock.patch.object(panel, "BASE", str(self.base)),
            mock.patch.object(panel, "STATE_F", str(self.base / "panel_state.json")),
            mock.patch.object(panel, "pid_of", return_value=0),
        ]
        for patch in self.patches:
            patch.start()
        panel._GC.update(t=0, v=None)
        self.ts = [int(time.mktime(time.strptime(run, "%Y-%m-%d_%H-%M-%S"))) for run in self.runs]

    def tearDown(self):
        for patch in reversed(self.patches):
            patch.stop()
        self.temp.cleanup()

    def write_json(self, path, data):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data), encoding="utf-8")

    def rec(self, index=0, **changes):
        result = {
            "input": self.host,
            "url": "http://app.example.com:80",
            "port": "80",
            "scheme": "http",
            "status_code": 403,
            "title": "403 Forbidden",
            "host_ip": ["34.208.8.81", "54.184.41.43"][index % 2],
            "webserver": "awselb/2.0",
            "tech": ["Amazon ELB"],
            "content_length": 118,
        }
        result.update(changes)
        return result

    def fixture(self, empty_latest=False):
        old, current = self.rec(0), self.rec(1)
        self.write_json(self.result / "httpx_cycles" / self.runs[0] / "httpx_results.json", [old])
        self.write_json(self.base / "archive" / self.company / self.scope_dir / self.runs[0] / "httpx_results.json", [old])
        self.write_json(self.result / "httpx_cycles" / self.runs[1] / "httpx_results.json", [current])
        self.write_json(self.result / "httpx_results_all.json", [current])
        self.write_json(self.result / "httpx_results.json", [] if empty_latest else [current])
        if empty_latest:
            self.write_json(self.result / "httpx_cycles" / self.runs[2] / "httpx_results.json", [])
        (self.result / "all_subdomains.txt").write_text(self.host + "\ndns.example.com\n")
        self.write_json(self.result / "assets.json", {
            self.host: {"host": self.host, "first_seen": self.ts[0] - 60, "last_seen": self.ts[1],
                        "first_resolved": self.ts[0], "ever_resolved": True,
                        "sources": [{"name": "subfinder", "first_seen": self.ts[0] - 60}]},
            "dns.example.com": {"host": "dns.example.com", "first_seen": self.ts[0], "last_seen": self.ts[1],
                                "first_resolved": self.ts[0], "ever_resolved": True, "sources": []},
        })
        for index in range(2):
            self.write_json(self.result / "dns_cycles" / self.runs[index] / "dns.json", [
                {"host": self.host, "ts": self.ts[index], "run": self.runs[index], "resolved": True,
                 "ips": ["54.184.41.43", "34.208.8.81"]},
                {"host": "dns.example.com", "ts": self.ts[index], "run": self.runs[index], "resolved": index == 0,
                 "ips": ["192.0.2.1"] if index == 0 else []},
            ])
        self.write_json(self.result / "dns.json", [
            {"host": self.host, "ts": self.ts[1], "run": self.runs[1], "resolved": True,
             "ips": ["54.184.41.43", "34.208.8.81"]},
            {"host": "dns.example.com", "ts": self.ts[1], "run": self.runs[1], "resolved": False, "ips": []},
        ])
        events = [
            {"ts": self.ts[0], "run": self.runs[0], "sev": "INFO", "type": "http_change",
             "title": "HTTP Meaningful Change", "target": "http://app.example.com:80", "detail": "IP changed"},
            {"ts": self.ts[1], "run": self.runs[1], "sev": "LOW", "type": "http_change",
             "title": "HTTP Meaningful Change", "target": "https://app.example.com:443", "detail": "Title changed"},
            {"ts": self.ts[1], "run": self.runs[1], "sev": "MEDIUM", "type": "new_asset",
             "title": "New asset", "target": "dns.example.com", "detail": "Discovered"},
        ]
        (self.result / "events.jsonl").write_text("\n".join(json.dumps(event) for event in events) + "\n")

    def test_httpx_jsonl_ignores_malformed_records(self):
        path = self.result / "legacy.json"
        path.write_text(json.dumps(self.rec()) + "\nnot-json\n[]\n" + json.dumps(self.rec(1)) + "\n")
        records = panel._read_httpx_records(str(path))
        self.assertEqual(len(records), 2)
        self.assertTrue(all(isinstance(record, dict) for record in records))

    def test_redirect_never_changes_original_probe_host(self):
        record = self.rec(url="https://login.outside.test/welcome")
        normalized = panel.normalize_host_record(record, self.company, self.scope_dir, self.scope)
        self.assertEqual(normalized["host"], self.host)
        self.assertEqual(normalized["url"], "http://app.example.com/")
        record["input"] = "outside.test"
        record["url"] = "http://app.example.com/"
        self.assertIsNone(panel.normalize_host_record(record, self.company, self.scope_dir, self.scope))

    def test_default_ports_normalize_equivalently(self):
        explicit = panel.normalize_host_record(self.rec(), self.company, self.scope_dir, self.scope)
        implicit = panel.normalize_host_record(self.rec(url="http://app.example.com/", port=""), self.company, self.scope_dir, self.scope)
        self.assertEqual(explicit["url"], implicit["url"])
        self.assertEqual(explicit["port"], implicit["port"])

    def test_scope_input_accepts_common_wildcard_and_url_forms(self):
        cases = {
            "asana.biz": "asana.biz",
            "*.asana.biz": "*.asana.biz",
            "*asana.biz": "*.asana.biz",
            ".asana.biz": "*.asana.biz",
            "HTTPS://ASANA.BIZ/path?q=1": "asana.biz",
            "https://*.asana.biz/": "*.asana.biz",
            "asana.biz:443": "asana.biz",
            "asana.biz.": "asana.biz",
        }
        for raw, expected in cases.items():
            with self.subTest(raw=raw):
                self.assertEqual(panel.parse_scope(raw), {"scope": expected})
        self.assertTrue(panel.scope_matches("*asana.biz", "app.asana.biz"))
        self.assertFalse(panel.scope_matches("*asana.biz", "evilasana.biz"))

    def test_removed_signal_types_are_not_exposed(self):
        self.write_json(self.base / "panel_state.json", {
            "resolved": {}, "first_seen": {},
            "prefs": {"internal_path": {"sev": "INFO", "enabled": True},
                      "gf_xss": {"sev": "INFO", "enabled": True}},
        })
        self.assertEqual(set(panel.load_state()["prefs"]), set(panel.SIG_TYPES))
        (self.result / "events.jsonl").write_text("\n".join([
            json.dumps({"ts": 1, "type": "internal_path", "target": self.host}),
            json.dumps({"ts": 2, "type": "gf_xss", "target": self.host}),
            json.dumps({"ts": 3, "type": "new_service", "target": self.host}),
        ]) + "\n")
        self.assertEqual([event["type"] for event in panel.decorate_events(self.company, self.scope_dir)],
                         ["new_service"])

    def test_malformed_numeric_fields_do_not_crash_inventory(self):
        normalized = panel.normalize_host_record(self.rec(status_code="broken", content_length="broken", scanned_at="broken"),
                                                 self.company, self.scope_dir, self.scope)
        self.assertIsNotNone(normalized)
        self.assertEqual(normalized["status"], 0)
        self.assertEqual(normalized["content_length"], 0)

    def test_captured_empty_response_is_distinct_from_legacy_missing_data(self):
        legacy = panel.normalize_host_record(self.rec(), self.company, self.scope_dir, self.scope)
        captured = panel.normalize_host_record(self.rec(response_captured=True), self.company, self.scope_dir, self.scope)
        self.assertIsNone(legacy["headers"])
        self.assertIsNone(legacy["body"])
        self.assertEqual(captured["headers"], {})
        self.assertEqual(captured["body"], "")

    def test_upgrade_lifecycle_keeps_earlier_retained_observations(self):
        self.fixture()
        assets_path = self.result / "assets.json"
        assets = json.loads(assets_path.read_text())
        assets[self.host]["first_seen"] = self.ts[2]
        assets[self.host]["first_resolved"] = self.ts[2]
        self.write_json(assets_path, assets)
        detail = panel.build_subdomain(self.company, self.scope_dir, self.host)
        self.assertEqual(detail["lifecycle"]["first_seen"], self.ts[0])
        self.assertEqual(detail["lifecycle"]["first_resolved"], self.ts[0])

    def test_service_lifecycle_survives_cycle_pruning(self):
        record = self.rec(1, scanned_at=self.ts[2], first_seen=self.ts[0], last_seen=self.ts[2])
        self.write_json(self.result / "httpx_results_all.json", [record])
        self.write_json(self.result / "httpx_results.json", [record])
        self.write_json(self.result / "httpx_cycles" / self.runs[2] / "httpx_results.json", [record])
        detail = panel.build_service(self.company, self.scope_dir, "http://app.example.com/")
        self.assertEqual(detail["current"]["first_seen"], self.ts[0])
        self.assertEqual(detail["current"]["last_seen"], self.ts[2])

    def test_lists_keep_response_payloads_on_detail_endpoint(self):
        record = self.rec(scanned_at=self.ts[1], response_captured=True,
                          headers={"server": "awselb/2.0"}, body="captured body")
        self.write_json(self.result / "httpx_results.json", [record])
        listing = panel.build_domain(self.company, self.scope_dir)
        self.assertNotIn("body", listing["hosts"][0])
        self.assertNotIn("headers", listing["hosts"][0])
        detail = panel.build_service(self.company, self.scope_dir, "http://app.example.com/")
        self.assertEqual(detail["current"]["body"], "captured body")
        self.assertEqual(detail["current"]["headers"], {"server": "awselb/2.0"})

    def test_history_is_newest_first_deduplicated_and_read_only(self):
        self.fixture()
        state_path = self.base / "panel_state.json"
        service = panel.build_service(self.company, self.scope_dir, "http://app.example.com:80/")
        self.assertEqual([row["scanned_at"] for row in service["snapshots"]], self.ts[1::-1])
        self.assertEqual(service["current"]["ip"], "54.184.41.43")
        domain = panel.build_domain(self.company, self.scope_dir)
        host = next(row for row in domain["hosts"] if row["host"] == self.host)
        self.assertEqual(host["first_seen"], self.ts[0])
        self.assertEqual(host["last_seen"], self.ts[1])
        panel.build_global()
        self.assertFalse(state_path.exists(), "Read APIs must not persist panel access times as discovery times")

    def test_retained_absent_service_is_offline(self):
        self.fixture(empty_latest=True)
        domain = panel.build_domain(self.company, self.scope_dir)
        host = next(row for row in domain["hosts"] if row["host"] == self.host)
        self.assertIs(host["live"], False)
        self.assertEqual(host["last_seen"], self.ts[1])
        service = panel.build_service(self.company, self.scope_dir, "http://app.example.com/")
        self.assertIs(service["live"], False)
        self.assertEqual(service["current"]["status"], 403)

    def test_subdomain_includes_dns_only_asset_and_accurate_sources(self):
        self.fixture()
        domain = panel.build_domain(self.company, self.scope_dir)
        rows = {row["host"]: row for row in domain["subdomains"]}
        self.assertIn("dns.example.com", rows)
        self.assertEqual(rows["dns.example.com"]["services"], 0)
        self.assertIs(rows["dns.example.com"]["dns_live"], False)
        detail = panel.build_subdomain(self.company, self.scope_dir, self.host)
        self.assertEqual(detail["lifecycle"]["first_seen"], self.ts[0] - 60)
        self.assertEqual(detail["sources"], [{"name": "subfinder", "first_seen": self.ts[0] - 60}])
        self.assertEqual([row["ts"] for row in detail["dns_history"]], self.ts[1::-1])
        self.assertEqual(len(detail["http_history"]), 1)

    def test_domain_view_hides_dns_only_names_and_exposes_only_counts(self):
        self.fixture()
        self.write_json(self.result / "dns_only_stats.json", {
            "total_observations": 37, "last_cycle_count": 4,
            "last_cycle": self.runs[1],
        })
        page = panel.domain_view(self.company, self.scope_dir, "subdomains", limit=25)
        self.assertEqual([row["host"] for row in page["subdomains"]], [self.host])
        self.assertEqual(page["page"]["total"], 1)
        overview = panel.domain_view(self.company, self.scope_dir, "overview")
        self.assertEqual(overview["dns_only_total"], 37)
        self.assertEqual(overview["dns_only_last"], 4)
        self.assertEqual(overview["all"], 1)

    def test_hosts_endpoint_is_server_paginated(self):
        records = []
        for index in range(30):
            host = f"app-{index:02d}.example.com"
            records.append(self.rec(input=host, url=f"http://{host}:80", scanned_at=self.ts[1],
                                    first_seen=self.ts[0], last_seen=self.ts[1]))
        self.write_json(self.result / "httpx_results_all.json", records)
        self.write_json(self.result / "httpx_results.json", records)
        first = panel.build_hosts(0, 25)
        second = panel.build_hosts(25, 25)
        self.assertEqual(len(first["hosts"]), 25)
        self.assertEqual(len(second["hosts"]), 5)
        self.assertTrue(first["page"]["has_more"])
        self.assertFalse(second["page"]["has_more"])

    def test_hosts_endpoint_streams_jsonl_index_without_full_inventory(self):
        records = []
        for index in range(80):
            host = f"stream-{index:03d}.example.com"
            records.append(self.rec(input=host, url=f"http://{host}:80", scanned_at=self.ts[1],
                                    first_seen=self.ts[0], last_seen=self.ts[1], live=index % 2 == 0))
        (self.result / "httpx_index.jsonl").write_text(
            "\n".join(json.dumps(item) for item in records) + "\n", encoding="utf-8")
        with mock.patch.object(panel, "_target_hosts", side_effect=AssertionError("legacy full reader used")):
            page = panel.build_hosts(25, 25, company=self.company, live="1", sort_by="status")
        self.assertEqual(page["page"]["total"], 40)
        self.assertEqual(len(page["hosts"]), 15)
        self.assertTrue(all(item["live"] is True for item in page["hosts"]))

    def test_service_events_do_not_mix_schemes(self):
        self.fixture()
        http = panel.build_service(self.company, self.scope_dir, "http://app.example.com:80")
        self.assertEqual(len(http["events"]), 1)
        self.assertEqual(http["events"][0]["sev"], "INFO")
        self.assertEqual(http["events"][0]["host"], self.host)
        detail = panel.build_subdomain(self.company, self.scope_dir, self.host)
        self.assertEqual(len(detail["events"]), 2)

    def test_info_has_explicit_lowest_severity_rank(self):
        self.fixture()
        result = panel.build_global()
        info = next(event for event in result["events"] if event["sev"] == "INFO")
        self.assertIs(info["muted"], True)
        state = panel.load_state()
        state["prefs"]["http_change"] = {"sev": "INFO", "enabled": True}
        self.write_json(self.base / "panel_state.json", state)
        panel._GC.update(t=0, v=None)
        result = panel.build_global()
        info = next(event for event in result["events"] if event["sev"] == "INFO")
        self.assertIs(info["muted"], False)

    def test_out_of_scope_identity_is_rejected(self):
        self.fixture()
        with self.assertRaises(ValueError):
            panel.build_subdomain(self.company, self.scope_dir, "other.test")
        with self.assertRaises(ValueError):
            panel.build_service(self.company, self.scope_dir, "https://other.test/")

    def test_http_routes_enforce_scope_and_directory_validation(self):
        self.fixture()
        with mock.patch.object(panel, "PASSWORD", ""):
            server = panel.ThreadingHTTPServer(("127.0.0.1", 0), panel.H)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                def request(path, params):
                    connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                    connection.request("GET", path + "?" + urlencode(params))
                    response = connection.getresponse()
                    status, body = response.status, response.read()
                    connection.close()
                    return status, body

                params = {"c": self.company, "d": self.scope_dir, "h": self.host}
                status, body = request("/api/subdomain", params)
                self.assertEqual(status, 200)
                self.assertEqual(json.loads(body)["host"], self.host)
                params["h"] = "outside.test"
                self.assertIn(request("/api/subdomain", params)[0], (400, 404))
                params = {"c": self.company, "d": "../../outside", "u": "http://app.example.com/"}
                self.assertIn(request("/api/service", params)[0], (400, 404))
            finally:
                server.shutdown()
                worker.join(timeout=5)
                server.server_close()

    def test_edit_target_normalizes_wildcard_and_keeps_stopped_target_stopped(self):
        payload = json.dumps({
            "company": self.company,
            "old_domain": self.scope_dir,
            "new_scope": "*api.example.com",
        })
        with mock.patch.object(panel, "PASSWORD", ""), \
                mock.patch.object(panel, "start_engine",
                                  side_effect=AssertionError("stopped target must not auto-start")):
            server = panel.ThreadingHTTPServer(("127.0.0.1", 0), panel.H)
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                connection = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=5)
                connection.request("POST", "/api/edit_target", body=payload,
                                   headers={"Content-Type": "application/json"})
                response = connection.getresponse()
                status, body = response.status, json.loads(response.read())
                connection.close()
                self.assertEqual(status, 200)
                self.assertTrue(body["ok"])
                self.assertIn("remains stopped", body["message"])
            finally:
                server.shutdown()
                worker.join(timeout=5)
                server.server_close()

        moved = self.base / "result" / self.company / "WILDCARD.api.example.com"
        self.assertFalse(self.result.exists())
        self.assertEqual((moved / "scope.txt").read_text().strip(), "*.api.example.com")

    def test_network_assets_are_canonical_and_never_expanded(self):
        small = panel.parse_network_asset("192.0.2.7/24")
        self.assertEqual(small["value"], "192.0.2.0/24")
        self.assertEqual(small["ip_count"], 256)
        self.assertFalse(small["too_large"])
        large = panel.parse_network_asset("10.0.0.0/8")
        self.assertEqual(large["ip_count"], 16777216)
        self.assertTrue(large["too_large"])
        self.assertNotIn("ips", large)
        asn = panel.parse_network_asset("as0015169")
        self.assertEqual(asn["value"], "AS15169")
        self.assertTrue(asn["too_large"])

    def test_company_assets_are_deduplicated_and_server_paginated(self):
        first, created = panel.add_network_asset(self.company, "192.0.2.1", "manual")
        self.assertTrue(created)
        duplicate, created = panel.add_network_asset(self.company, "192.0.2.1", "manual")
        self.assertFalse(created)
        self.assertEqual(first["id"], duplicate["id"])
        state = panel.load_company_state(self.company)
        for index in range(60):
            item = panel.parse_network_asset(f"198.51.100.{index}")
            item.update(source="test", created=index, last_seen=index, status="active")
            state["network_assets"].append(item)
        panel.save_company_state(self.company, state)
        first_page = panel.company_view(self.company, "assets", offset=0, limit=25)
        second_page = panel.company_view(self.company, "assets", offset=25, limit=25)
        self.assertEqual(len(first_page["items"]), 25)
        self.assertEqual(len(second_page["items"]), 25)
        self.assertTrue(first_page["page"]["has_more"])

    def test_company_overview_uses_small_summary_not_full_inventory(self):
        self.write_json(self.result / "http_summary.json", {
            "subdomains": 12000, "services": 18000,
            "statuses": {"2xx": 100, "3xx": 20, "4xx": 17000, "5xx": 880},
            "last_activity": self.ts[1],
        })
        with mock.patch.object(panel, "_target_hosts", side_effect=AssertionError("must not decode full inventory")):
            view = panel.company_view(self.company, "overview", limit=25)
        self.assertEqual(view["overview"]["subdomains"], 12000)
        self.assertEqual(view["items"][0]["services"], 18000)
        self.assertEqual(view["items"][0]["statuses"]["5xx"], 880)

    def test_bulk_and_hackerone_import_add_stopped_scopes(self):
        payload = json.dumps({"structured_scopes": [
            {"asset_identifier": "api.example.com"},
            {"asset_identifier": "203.0.113.0/24"},
            {"asset_identifier": "AS64500"},
        ]})
        report = panel.import_company_assets(self.company, payload, "hackerone")
        self.assertEqual(report["domains"], 1)
        self.assertEqual(report["network_assets"], 2)
        added = self.base / "result" / self.company / "api.example.com" / "scope.txt"
        self.assertEqual(added.read_text().strip(), "api.example.com")
        self.assertEqual(panel.pid_of(self.company, "api.example.com"), 0)

    def test_network_recommendation_accept_keeps_large_prefix_review_only(self):
        (self.result / "cidrs.txt").write_text("10.0.0.0/8\n192.0.2.0/24\n")
        recommendations = panel.company_recommendations(self.company, "network")
        large = next(item for item in recommendations if item["value"] == "10.0.0.0/8")
        panel.recommendation_action(self.company, "network", large["id"], "accept")
        asset = next(item for item in panel.load_company_state(self.company)["network_assets"]
                     if item["value"] == "10.0.0.0/8")
        self.assertEqual(asset["status"], "review")
        self.assertTrue(asset["too_large"])

    def test_domain_recommendation_is_bounded_and_accepts_stopped(self):
        (self.result / "all_subdomains.txt").write_text(
            "a.team.example.com\nb.team.example.com\n", encoding="utf-8")
        recommendations = panel.company_recommendations(self.company, "domain")
        promoted = next(item for item in recommendations if item["value"] == "team.example.com")
        self.assertEqual(promoted["matches"], 2)
        panel.recommendation_action(self.company, "domain", promoted["id"], "accept")
        added = self.base / "result" / self.company / "WILDCARD.team.example.com" / "scope.txt"
        self.assertEqual(added.read_text().strip(), "*.team.example.com")
        self.assertEqual(panel.pid_of(self.company, "WILDCARD.team.example.com"), 0)

    def test_batch_recommendation_action_only_handles_loaded_ids(self):
        (self.result / "all_subdomains.txt").write_text(
            "a.team.example.com\nb.team.example.com\n"
            "a.api.example.com\nb.api.example.com\n"
            "a.dev.example.com\nb.dev.example.com\n", encoding="utf-8")
        recommendations = panel.company_recommendations(self.company, "domain")
        self.assertGreaterEqual(len(recommendations), 3)
        loaded = recommendations[:2]
        message = panel.recommendation_action_many(
            self.company, "domain", [item["id"] for item in loaded], "dismiss")
        self.assertIn("2 loaded recommendations dismissed", message)
        remaining_ids = {item["id"] for item in panel.company_recommendations(self.company, "domain")}
        self.assertTrue(all(item["id"] not in remaining_ids for item in loaded))
        self.assertIn(recommendations[2]["id"], remaining_ids)
        dismissed = panel.load_company_state(self.company)["dismissed"]["domain"]
        self.assertEqual(set(dismissed), {item["id"] for item in loaded})

    def test_wordlist_selection_is_canonical_and_persisted_per_scope(self):
        selected = panel.save_target_config(
            self.company, self.scope_dir, ["large", "small", "invalid", "small"])
        self.assertEqual(selected, ["small", "large"])
        config = json.loads((self.result / "config.json").read_text())
        self.assertEqual(config["wordlists"], ["small", "large"])
        self.assertTrue(config["enable_permutations"])

    def test_reset_removes_only_interrupted_cycle(self):
        current, completed = "2026-11-13_01-02-03", "2026-11-12_01-02-03"
        self.write_json(self.result / "cycle_state.json",
                        {"cycle": 4, "run_id": current, "incomplete": True})
        for run in (current, completed):
            self.write_json(self.result / "dns_cycles" / run / "dns.json", [])
            self.write_json(self.result / "httpx_cycles" / run / "httpx_results.json", [])
            self.write_json(self.base / "archive" / self.company / self.scope_dir / run / "marker.json", {})
        (self.base / "work" / self.company / self.scope_dir).mkdir(parents=True)
        ok, _ = panel.reset_cycle(self.company, self.scope_dir)
        self.assertTrue(ok)
        self.assertFalse((self.result / "dns_cycles" / current).exists())
        self.assertTrue((self.result / "dns_cycles" / completed).exists())
        self.assertTrue((self.base / "archive" / self.company / self.scope_dir / completed).exists())
        self.assertFalse(json.loads((self.result / "cycle_state.json").read_text())["incomplete"])

    def test_company_family_includes_all_tiers(self):
        for name, parent, tier in (("target2", self.company, 2), ("target3", "target2", 3)):
            (self.base / "result" / name).mkdir(parents=True)
            panel.save_company_state(name, {"parent": parent, "tier": tier,
                                            "network_assets": [], "dismissed": {}})
        self.assertEqual(panel.company_family(self.company), [self.company, "target2", "target3"])


if __name__ == "__main__":
    unittest.main()
