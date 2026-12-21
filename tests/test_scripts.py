"""Offline tests for the equivalent Python and Bash experiment scripts."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
from pathlib import Path
import re
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import (cleanup, common, load_images, measure_instructions, probe_vectors,
                     profile_bind, run_poc, summarize)

ROOT = Path(__file__).resolve().parent.parent


class CommonHelpers(unittest.TestCase):
    def test_expand_rates(self):
        self.assertEqual(common.expand_rates("32:128:32"), "32,64,96,128")
        self.assertEqual(common.expand_rates("8:24:8"), "8,16,24")
        with self.assertRaises(common.ScriptError):
            common.expand_rates("10:5:1")

    def test_load_vectors_all_configured_resolvers(self):
        for resolver in ("bind", "unbound", "knot", "pdns", "technitium"):
            order, vectors = common.load_vectors(resolver, "config/attack-vectors.tsv")
            self.assertGreater(len(order), 0)
            self.assertIn("delegationtrap", vectors)
            self.assertEqual(vectors["referraltrap"]["nsbad"], "yes")

    def test_vector_table_defaults_to_the_output_of_e1(self):
        self.assertEqual(common.vector_table("knot"),
                         common.ROOT_DIR / "data" / "knot" / "attack-vectors.tsv")
        self.assertEqual(common.vector_table("bind", "config/attack-vectors.tsv"),
                         common.ROOT_DIR / "config" / "attack-vectors.tsv")
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(common, "ROOT_DIR", Path(tmp)):
                with self.assertRaises(common.ScriptError) as caught:
                    common.load_vectors("bind")
                self.assertIn("probe_vectors", str(caught.exception))
                with self.assertRaises(common.ScriptError) as caught:
                    common.load_vectors("bind", "missing.tsv")
                self.assertIn("not found", str(caught.exception))
                table = Path(tmp) / "data" / "bind" / "attack-vectors.tsv"
                table.parent.mkdir(parents=True)
                table.write_text(
                    "bind\tdelegationtrap\tatk-ksk0zsk0ds0sig1tk1-keytrap.test\tA\t20\tno\n",
                    encoding="utf-8")
                order, vectors = common.load_vectors("bind")
            self.assertEqual(order, ["delegationtrap"])
            self.assertEqual(vectors["delegationtrap"]["depth"], 20)

    def test_build_query_name(self):
        self.assertEqual(common.build_query_name("nodnssec", 1), "w1.1-nodnssec")
        self.assertEqual(common.build_query_name("x.test", 3), "w.w.w1.1-x.test")

    def test_resolver_protocols_and_root(self):
        for resolver in ("bind", "unbound", "knot", "technitium"):
            self.assertEqual(common.resolver_protocols(resolver), ["udp"])
        self.assertEqual(common.resolver_protocols("pdns"), ["tcp"])
        self.assertEqual(common.resolver_protocols("bind", "tcp"), ["tcp"])
        self.assertEqual(common.resolver_protocols("bind", "both"), ["udp", "tcp"])
        self.assertTrue(common.resolver_needs_root("knot"))
        self.assertTrue(common.resolver_needs_root("technitium"))
        self.assertFalse(common.resolver_needs_root("bind"))
        self.assertEqual(common.compose_cmd("bind", "up", "-d"), ["docker", "compose", "up", "-d"])
        self.assertEqual(
            common.compose_cmd("knot", "up", "-d"),
            ["docker", "compose", "--profile", "root", "up", "-d"],
        )


class RunPocOffline(unittest.TestCase):
    def test_cli_presets_and_flags(self):
        cfg = common.TestbedConfig()
        parser = run_poc.build_parser(cfg)

        # The paper's ramp is the default: 10 s steps, and main() fills in
        # 32..512 QPS when no rate list is given.
        defaults = parser.parse_args([])
        self.assertEqual(defaults.step_duration, 10)
        self.assertEqual(defaults.rates, "")

        args = parser.parse_args(["--no-build", "--paper", "delegationtrap", "tagtrap"])
        self.assertTrue(args.no_build)
        self.assertEqual(args.step_duration, 10)
        self.assertEqual(args.rates, common.expand_rates("32:512:32"))
        self.assertEqual(args.vectors, ["delegationtrap", "tagtrap"])
        self.assertEqual(args.vector_table, "")

        args_table = parser.parse_args(["--vector-table", "config/attack-vectors.tsv"])
        self.assertEqual(args_table.vector_table, "config/attack-vectors.tsv")

        args_unbound = parser.parse_args(["--resolver", "unbound", "--paper-unbound"])
        self.assertEqual(args_unbound.step_duration, 60)
        self.assertEqual(args_unbound.rates, common.expand_rates("8:128:8"))

        args_profile = parser.parse_args([
            "--no-build", "--skip-selfcheck", "--profile",
            "--bind-versions", "9.20.2 9.20.22",
            "--profile-rate", "256", "--profile-duration", "60",
            "--profile-callgraph", "false", "delegationtrap",
        ])
        self.assertTrue(args_profile.profile)
        self.assertFalse(args_profile.profile_callgraph)
        self.assertEqual(args_profile.bind_versions, "9.20.2 9.20.22")

    def test_generate_metadata_schema(self):
        cfg = common.TestbedConfig(
            resolver="bind", resolver_cpus=8, resolver_quota="8",
            visible_cpus=16, resolver_version="9.20.12",
            authority_cpus="8", nsbad_cpus="8",
        )
        with tempfile.TemporaryDirectory() as tmp:
            meta = run_poc.generate_metadata(
                cfg, tmp,
                vector="delegationtrap",
                domain="example.test",
                depth=20,
                step_duration=10,
                client_domain="123retrap.nodnssec",
                client_zone="nodnssec",
                qtype="A",
                protocol="tcp",
                rates=[32, 64, 96],
                client_dnssec=False,
                client_cached=False,
            )
            loaded = json.loads((Path(tmp) / "metadata.json").read_text(encoding="utf-8"))
        self.assertEqual(loaded, meta)
        self.assertEqual(loaded["EvaluatedResolver"], "BIND")
        self.assertEqual(loaded["VectorTable"], "data/bind/attack-vectors.tsv")
        self.assertTrue(loaded["ResolverPinned"])
        self.assertEqual(loaded["ResolverCPUs"], 8)
        self.assertEqual(loaded["ProgressiveRateList"], [32, 64, 96])
        self.assertEqual(loaded["AttackDuration"], 30)
        self.assertEqual(loaded["QueryDuration"], 50)

    def test_bind_versions_rejected_for_non_bind(self):
        buf = io.StringIO()
        with redirect_stderr(buf):
            rc = run_poc.main(["--resolver", "unbound", "--bind-versions", "9.20.2 9.20.22"])
        self.assertEqual(rc, 1)
        self.assertIn("--bind-versions only applies to BIND", buf.getvalue())


class MeasureInstructionsOffline(unittest.TestCase):
    def test_parse_perf_and_median(self):
        sample = """
 Performance counter stats for process id '42':

     1,234,567,890      instructions:u

      10.001234567 seconds time elapsed
"""
        self.assertEqual(measure_instructions.parse_perf(sample), "1234567890")
        self.assertEqual(measure_instructions.parse_perf("not supported"), "nan")
        self.assertEqual(measure_instructions.calc_median(["10", "30", "20"]), "20.0")
        self.assertEqual(measure_instructions.calc_median(["10", "nan", "30"]), "20.0")
        self.assertEqual(measure_instructions.calc_median(["nan"]), "nan")

    def test_paper_reference_and_comparison_table(self):
        paper_i, paper_x = measure_instructions.load_paper_reference("bind", "delegationtrap")
        self.assertTrue(paper_i)
        self.assertEqual(paper_x, "1256")
        self.assertEqual(measure_instructions.load_paper_reference("knot", "delegationtrap"), ("", ""))

        with tempfile.TemporaryDirectory() as tmp:
            csv_path = Path(tmp) / "results.csv"
            md_path = Path(tmp) / "comparison.md"
            csv_path.write_text(
                "case,domain,qtype,depth,protocol,repeats,requests_per_window,"
                "instructions,cpu_ms,wall_ms,paper_instructions,paper_x\n"
                "uncached,nodnssec,A,1,tcp,3,100,1000000,1.0,2.0,623438,1\n"
                "delegationtrap,d.test,A,20,tcp,3,1,1256000000,50.0,60.0,783135147,1256\n",
                encoding="utf-8",
            )
            with redirect_stdout(io.StringIO()):
                md = measure_instructions.write_comparison(csv_path, md_path, "BIND 9.20.12 (tcp)")
            self.assertEqual(md_path.read_text(encoding="utf-8"), md)
        self.assertIn("| delegationtrap | 1256000000 | 1256x | 783135147 | 1256x | 50.00 | 50x |", md)


class ProbeVectorsOffline(unittest.TestCase):
    class FakeProber(probe_vectors.Prober):
        """Answers from a fixed limit instead of a resolver."""

        def __init__(self, limit):
            self.limit = limit
            self.trace = []

        def reset(self):
            pass

        def ask(self, spec, label, cold=False):
            value = int(re.search(r"=(\d+)", label).group(1))
            self.trace.append(label)
            return value <= self.limit

    def setUp(self):
        self.axes = {axis.name: axis for axis in probe_vectors.make_axes("test", 512)}

    def test_find_bound_matches_a_known_limit(self):
        for name, limit in (("ksk", 98), ("ds", 99), ("rrsig", 1), ("rr", 100),
                            ("cname", 11), ("delegation", 23)):
            outcome = probe_vectors.find_bound(self.FakeProber(limit), self.axes[name])
            self.assertEqual((outcome.bound, outcome.blocked_at), (limit, limit + 1), name)

    def test_find_bound_without_a_limit_and_without_a_viable_value(self):
        outcome = probe_vectors.find_bound(self.FakeProber(10 ** 9), self.axes["nsec"])
        self.assertEqual((outcome.bound, outcome.blocked_at), (112, None))
        outcome = probe_vectors.find_bound(self.FakeProber(0), self.axes["rrsig"])
        self.assertEqual((outcome.bound, outcome.blocked_at), (None, 1))

    def test_blocked_setting_is_confirmed_from_a_clean_state(self):
        class Flaky(probe_vectors.Prober):
            def __init__(self):
                self.failed = set()

            def reset(self):
                pass

            def ask(self, spec, label, cold=False):
                value = int(re.search(r"=(\d+)", label).group(1))
                if value == 64 and value not in self.failed:
                    self.failed.add(value)   # a limit of the accumulated state, not of the resolver
                    return False
                return value <= 98

        outcome = probe_vectors.find_bound(Flaky(), self.axes["ksk"])
        self.assertEqual((outcome.bound, outcome.blocked_at), (98, 99))

    def test_shrink_halves_the_largest_parameter(self):
        self.assertEqual(list(probe_vectors.shrink((4, 4), (0, 0))),
                         [(4, 4), (2, 4), (2, 2), (1, 2), (1, 1), (0, 1), (0, 0)])
        self.assertEqual(list(probe_vectors.shrink((0, 0), (0, 0))), [(0, 0)])

    def test_axes_encode_the_documented_parameters(self):
        axes = {axis.name: axis for axis in probe_vectors.make_axes("trap", 48)}
        self.assertEqual(axes["ksk"].spec(98).domain, "atk-ksk98zsk0ds0sig0tk0-keytrap.trap")
        self.assertEqual(axes["ds"].spec(99).domain, "atk-ksk0zsk0ds99sig0tk0-keytrap.trap")
        self.assertEqual(axes["rrsig"].spec(1).domain, "atk-ksk0zsk0ds0sig1tk1-keytrap.trap")
        self.assertEqual(axes["rr"].spec(100).domain, "n100s48-ksk0zsk0ds0sig1tk1-rrsettrap.trap")
        self.assertEqual(axes["rr"].spec(100).qtype, "TXT")
        self.assertEqual(axes["cname"].spec(11).domain, "cname11-ksk0zsk0ds0sig1tk1-cnametrap.trap")
        self.assertEqual(axes["ns"].spec(20).domain, "ns20-ksk0zsk0ds0sig1tk1-referraltrap.trap")
        self.assertEqual(axes["delegation"].spec(20).depth, 20)
        self.assertTrue(axes["delegation"].cold and axes["cname"].cold)
        self.assertFalse(axes["ksk"].cold)
        self.assertEqual(axes["tag_dnskey"].spec(98).domain, "k98d1r0-ksk0zsk0ds0sig1tk1-tagtrap.trap")
        self.assertEqual(axes["tag_ds"].spec(99).domain, "k1d99r0-ksk0zsk0ds0sig1tk1-tagtrap.trap")
        self.assertEqual(axes["nsec"].spec(15).domain, "nsec15-ksk0zsk0ds0sig0tk1-nsectrap.trap")
        self.assertEqual(axes["nsec"].spec(15).rule, "negative")
        self.assertEqual(axes["ns"].spec(20).rule, "delegated")
        self.assertEqual(axes["ns"].minimum, 2)
        self.assertEqual(common.referral_ns_count("ns20-ksk0zsk0ds0sig1tk1-referraltrap.test"), 20)
        self.assertEqual(common.referral_ns_count("atk-ksk0zsk0ds0sig1tk1-keytrap.test"), 2)
        self.assertEqual(axes["ksk"].spec(1).rule, "answer")
        fallback = probe_vectors.nsec_fallback_axis("test")
        self.assertEqual(fallback.spec(15).domain, "nsec15-ksk0zsk0ds0sig1tk1-nsectrap.test")
        self.assertEqual(fallback.spec(15).rule, "reply")

    def test_worsttrap_keeps_the_bounds_and_searches_the_depth(self):
        class DepthLimit(probe_vectors.Prober):
            def __init__(self, limit):
                self.limit = limit
                self.trace = []

            def reset(self):
                pass

            def ask(self, spec, label, cold=False):
                self.trace.append((label, spec.depth))
                return spec.depth <= self.limit

        spec, text = probe_vectors.worsttrap_vector(DepthLimit(20), "test", 512, 100, 98, 99, 23)
        self.assertEqual((spec.depth, spec.domain), (20, "n100s512-ksk98zsk0ds99sig1tk0-rrsettrap.test"))
        self.assertEqual(text, "n100 ksk98 ds99 depth 20")
        spec, _ = probe_vectors.worsttrap_vector(DepthLimit(23), "test", 512, 100, 98, 99, 23)
        self.assertEqual(spec.depth, 23)
        spec, _ = probe_vectors.worsttrap_vector(DepthLimit(0), "test", 512, 100, 98, 99, 23)
        self.assertIsNone(spec)

    def test_viability_rules(self):
        answer = probe_vectors.Spec("x.test")
        reply = probe_vectors.Spec("x.test", rule="reply")
        self.assertTrue(probe_vectors.is_viable(answer, "NOERROR", 1))
        self.assertFalse(probe_vectors.is_viable(answer, "NOERROR", 0))
        self.assertFalse(probe_vectors.is_viable(answer, "SERVFAIL", 0))
        self.assertFalse(probe_vectors.is_viable(answer, "", 0))
        self.assertTrue(probe_vectors.is_viable(reply, "SERVFAIL", 0))
        self.assertTrue(probe_vectors.is_viable(reply, "NXDOMAIN", 0))
        self.assertFalse(probe_vectors.is_viable(reply, "REFUSED", 0))
        self.assertFalse(probe_vectors.is_viable(reply, "", 0))
        delegated = probe_vectors.Spec("x.test", rule="delegated")
        self.assertTrue(probe_vectors.is_viable(delegated, "SERVFAIL", 0, True))
        self.assertFalse(probe_vectors.is_viable(delegated, "NOERROR", 1, False))
        self.assertFalse(probe_vectors.is_viable(delegated, "NOERROR", 1))
        negative = probe_vectors.Spec("x.test", rule="negative")
        self.assertTrue(probe_vectors.is_viable(negative, "NXDOMAIN", 0))
        self.assertFalse(probe_vectors.is_viable(negative, "SERVFAIL", 0))
        self.assertFalse(probe_vectors.is_viable(negative, "", 0))

    def test_written_table_is_read_back(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "data" / "bind" / "attack-vectors.tsv"
            probe_vectors.write_table(
                path, "bind",
                {"delegationtrap": ("atk-ksk0zsk0ds0sig1tk1-keytrap.test", "A", 20, "no")},
                ["header", ""])
            self.assertTrue(path.read_text(encoding="utf-8").startswith("# header\n#\n\n"))
            with patch.object(common, "ROOT_DIR", Path(tmp)):
                order, vectors = common.load_vectors("bind")
        self.assertEqual(order, ["delegationtrap"])
        self.assertEqual(vectors["delegationtrap"], {
            "domain": "atk-ksk0zsk0ds0sig1tk1-keytrap.test",
            "qtype": "A", "depth": 20, "nsbad": "no",
        })


class ProfileBindOffline(unittest.TestCase):
    def test_profile_dirs_are_sorted_and_must_hold_stacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name, stacks in (("delegationtrap_profile_v9.20.2_20261219_100000", True),
                                 ("delegationtrap_profile_v9.20.2_20261219_090000", False),
                                 ("delegationtrap_profile_v9.20.22_20261219_100000", True)):
                (root / name).mkdir()
                if stacks:
                    (root / name / "perf.stacks").write_text("x", encoding="utf-8")
            self.assertEqual([path.name for path in profile_bind.profile_dirs(root, "delegationtrap", "9.20.2")],
                             ["delegationtrap_profile_v9.20.2_20261219_100000"])
            self.assertEqual([path.name for path in profile_bind.profile_dirs(root, "delegationtrap", "9.20.22")],
                             ["delegationtrap_profile_v9.20.22_20261219_100000"])

    def test_one_worker_thread_is_the_default(self):
        self.assertEqual(profile_bind.build_parser().parse_args([]).bind_flags, "-n 1")
        self.assertEqual(profile_bind.build_parser().parse_args(["--bind-flags", ""]).bind_flags, "")

    def test_flame_graph_reports_a_missing_perl(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(profile_bind.shutil, "which", return_value=None):
            self.assertFalse(profile_bind.flame_graph(Path(tmp) / "perf.stacks", Path(tmp) / "out.svg", "t"))


class SummarizeOffline(unittest.TestCase):
    def test_plot_option_renders_every_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "run1").mkdir()
            done = subprocess.CompletedProcess([], 0, stdout="", stderr="")
            with patch.object(summarize.subprocess, "run", return_value=done) as run_mock, \
                    redirect_stdout(io.StringIO()):
                summarize.render_plots(tmp, ["run1"])
        command = run_mock.call_args[0][0]
        self.assertIn("--save", command)
        self.assertEqual(command[-1], str(Path(tmp) / "run1" / "plot.pdf"))

    def test_plot_option_reports_missing_packages(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "run1").mkdir()
            failed = subprocess.CompletedProcess([], 1, stdout="", stderr="No module named 'pandas'")
            with patch.object(summarize.subprocess, "run", return_value=failed), \
                    self.assertRaises(SystemExit) as caught:
                summarize.render_plots(tmp, ["run1"])
        self.assertIn("pandas, matplotlib and numpy", str(caught.exception))


class UtilityScriptsOffline(unittest.TestCase):
    def test_cleanup_keeps_gitkeep(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            data = root / "data"
            data.mkdir()
            (data / ".gitkeep").write_text("", encoding="utf-8")
            (data / "bind").mkdir()
            (data / "bind" / "sample.csv").write_text("x", encoding="utf-8")
            with patch.object(cleanup, "ROOT_DIR", root), \
                    patch.object(cleanup.subprocess, "run") as run_mock, \
                    redirect_stdout(io.StringIO()):
                self.assertEqual(cleanup.main(["--all"]), 0)
            run_mock.assert_called_once()
            self.assertEqual([p.name for p in data.iterdir()], [".gitkeep"])

    def test_load_images_reports_missing_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            buf = io.StringIO()
            with patch.object(common, "ROOT_DIR", Path(tmp)), redirect_stderr(buf):
                self.assertEqual(load_images.main([]), 1)
            self.assertIn("retrap-amd64.tar.gz", buf.getvalue())

    def test_bash_scripts_syntax_and_python_parity(self):
        for name in ("setup", "probe_vectors", "run_poc", "measure_instructions", "profile_bind",
                     "cleanup", "load_images"):
            sh = ROOT / "scripts" / f"{name}.sh"
            py = ROOT / "scripts" / f"{name}.py"
            self.assertTrue(sh.is_file(), f"missing {sh}")
            self.assertTrue(py.is_file(), f"missing {py}")
            res = subprocess.run(["bash", "-n", str(sh)], capture_output=True, text=True)
            self.assertEqual(res.returncode, 0, f"bash -n failed for {sh}: {res.stderr}")


if __name__ == "__main__":
    unittest.main()
