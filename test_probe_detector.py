import contextlib
import html
import io
import json
import re
import shutil
import subprocess
import unittest
from pathlib import Path

import probe_detector as pd

HERE = Path(__file__).parent


def rec(path, status=200, second=0, ua="ua-a", ip="203.0.113.5", **extra):
    return json.dumps({"ip": ip, "path": path, "status": status, "ua": ua, "time": 1700000000 + second, **extra})


def one(lines):
    return pd.analyze(lines)["results"][0]


def cli(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = pd.main([str(a) for a in args])
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class ParsingTests(unittest.TestCase):
    def test_combined_common_and_json_formats(self):
        common = '203.0.113.1 - - [15/Jan/2026:10:00:00 +0000] "GET /a?x=1 HTTP/1.1" 404 10'
        combined = common + ' "-" "Demo/1.0"'
        alt = '{"client_ip":"203.0.113.2","url":"https://staging.example.com/b","status":"403","user_agent":"u"}'
        self.assertEqual(pd.parse_line(common)["ua"], "")
        self.assertEqual(pd.parse_line(combined)["ua"], "Demo/1.0")
        self.assertEqual(pd.parse_line(combined)["path"], "/a")
        e = pd.parse_line(alt)
        self.assertEqual((e["ip"], e["path"], e["status"], e["host"]),
                         ("203.0.113.2", "/b", 403, "staging.example.com"))

    def test_junk_is_skipped_not_fatal(self):
        report = pd.analyze(["garbage", "{broken", '{"ip":"x"}', rec("/")])
        self.assertEqual((report["parsed"], report["skipped"]), (1, 3))


class DetectorTests(unittest.TestCase):
    def test_sensitive_paths_and_served_2xx(self):
        r = one([rec("/.env", 200), rec("/%2egit/config", 404), rec("/app.js.map")])
        self.assertEqual(r["evidence"]["sensitive_paths"], 2)
        self.assertEqual(r["evidence"]["source_maps"], 1)
        self.assertEqual(r["served_2xx"], ["/.env"])

    def test_404_burst_needs_time_density(self):
        fast = one([rec(f"/x{c}", 404, i) for i, c in enumerate("abcdefgh")])
        slow = one([rec(f"/x{c}", 404, i * 600) for i, c in enumerate("abcdefgh")])
        self.assertIn("404_burst", fast["points"])
        self.assertNotIn("404_burst", slow["points"])

    def test_id_enumeration_in_query_and_path(self):
        for paths in ([f"/i?invoice={n}" for n in range(1, 6)], [f"/deploy/pr-{n}" for n in range(1, 6)]):
            self.assertIn("id_enumeration", one([rec(p) for p in paths])["points"], paths)

    def test_pagination_and_scattered_ids_are_not_enumeration(self):
        for paths in ([f"/blog?page={n}" for n in range(1, 9)], [f"/item/{n}" for n in (5, 90, 300, 812, 4000)]):
            self.assertNotIn("id_enumeration", one([rec(p) for p in paths])["points"], paths)

    def test_ua_switch_needs_same_path_new_ua_and_short_gap(self):
        def switched(path, ua, second):
            return "ua_switch_after_403" in one([rec("/a", 403), rec(path, 200, second, ua)])["points"]
        self.assertTrue(switched("/a", "ua-b", 10))
        self.assertFalse(switched("/a", "ua-a", 10))
        self.assertFalse(switched("/b", "ua-b", 10))
        self.assertFalse(switched("/a", "ua-b", 9000))

    def test_429_persistence(self):
        r = one([rec("/api", 429, i) for i in range(5)])
        self.assertEqual(r["points"], {"429_persistence": 20})

    def test_preview_host_alone_scores_nothing(self):
        r = one([rec("/", host="staging.example.com")])
        self.assertEqual((r["score"], r["evidence"]["preview_host_hits"]), (0, 1))

    def test_single_behaviour_is_never_likely(self):
        r = one([rec(p, 404, i * 100) for i, p in enumerate(["/.env", "/.git/HEAD", "/a.sql", "/admin", "/debug", "/console"])])
        self.assertGreaterEqual(r["score"], pd.LIKELY)
        self.assertEqual(r["verdict"], "suspicious")


class CliTests(unittest.TestCase):
    def test_attack_sample_exits_2(self):
        code, out, _ = cli(HERE / "sample_attack.log", "--json")
        top = json.loads(out)["results"][0]
        self.assertEqual((code, top["ip"], top["verdict"]), (2, "203.0.113.66", "likely-agent-probe"))

    def test_clean_sample_exits_0(self):
        code, out, _ = cli(HERE / "sample_clean.log", "--json")
        self.assertEqual(code, 0)
        self.assertEqual({r["verdict"] for r in json.loads(out)["results"]}, {"clean"})

    def test_errors_exit_1(self):
        self.assertEqual(cli(HERE / "no-such.log")[0], 1)
        self.assertEqual(cli(HERE / "README.md")[0], 1)  # nothing parseable
        self.assertEqual(cli("--bogus")[0], 1)           # usage error must not look like a detection

    def test_min_score_filters_output_not_exit_code(self):
        code, out, _ = cli(HERE / "sample_attack.log", "--json", "--min-score", "101")
        self.assertEqual((code, json.loads(out)["results"]), (2, []))

    def test_control_characters_not_printed(self):
        report = pd.analyze([rec("/.env\x1b[2J", ip="203.0.113.9\x1b]0;x\x07")])
        text = pd.render(report, report["results"])
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\x07", text)


class PageTests(unittest.TestCase):
    page = (HERE / "index.html").read_text()

    def test_embedded_samples_match_files(self):
        attack = re.search(r"<textarea[^>]*>(.*?)</textarea>", self.page, re.S)[1]
        clean = re.search(r'id="clean-sample">(.*?)</script>', self.page, re.S)[1]
        self.assertEqual(html.unescape(attack).strip(), (HERE / "sample_attack.log").read_text().strip())
        self.assertEqual(clean.strip(), (HERE / "sample_clean.log").read_text().strip())

    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_js_port_matches_python(self):
        core = re.search(r'<script id="core">(.*?)</script>', self.page, re.S)[1]
        js = core + '\nprocess.stdout.write(JSON.stringify(analyze(require("fs").readFileSync(0,"utf8"))));'
        mixed = [rec(f"/i?invoice={n}", 429, n) for n in range(1, 8)] + [rec("/a", 403, 20), rec("/a", 200, 21, "b")]
        cases = [(HERE / "sample_attack.log").read_text(), (HERE / "sample_clean.log").read_text(), "\n".join(mixed)]
        for text in cases:
            got = subprocess.run(["node", "-e", js], input=text, capture_output=True, text=True, check=True).stdout
            self.assertEqual(json.loads(got), pd.analyze(text.splitlines()))


if __name__ == "__main__":
    unittest.main()
