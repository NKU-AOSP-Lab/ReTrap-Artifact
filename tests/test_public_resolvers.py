import contextlib
import csv
import io
from pathlib import Path
import struct
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts" / "public_resolvers"))
import probe_public_resolvers as pr  # noqa: E402


def _make_dns_response(qname: str, qtype: int, rcode: int = 0, tc: bool = False,
                       answers=()) -> bytes:
    """Construct a minimal RFC 1035 DNS response packet for offline tests."""
    flags = 0x8180 | (0x0200 if tc else 0) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", 0x1234, flags, 1, len(answers), 0, 0)
    question = pr.encode_dns_name(qname) + struct.pack("!HH", qtype, pr.QCLASS_IN)
    body = bytearray()
    for rtype, rdata in answers:
        # Use a compression pointer to offset 12 (the question name)
        body.extend(b"\xc0\x0c")
        body.extend(struct.pack("!HHIH", rtype, pr.QCLASS_IN, 60, len(rdata)))
        body.extend(rdata)
    return header + question + bytes(body)


class PublicResolverProberTests(unittest.TestCase):
    def test_encode_and_decode_dns_with_pointer_compression(self):
        qname = pr.build_qname("cname", 12, "example.net", "rxid")
        self.assertEqual(qname, "rxid.cname12-ksk0zsk0ds0sig0tk1-cnametrap.example.net")
        txid, raw_query = pr.encode_dns_query(qname, pr.QTYPE_A, txid=0x4242, edns=True)
        self.assertEqual(txid, 0x4242)
        self.assertGreater(len(raw_query), 12)

        pkt = _make_dns_response(
            qname, pr.QTYPE_A, rcode=0, tc=False,
            answers=[(5, b"\x01a\x00"), (pr.QTYPE_A, b"\xc0\x00\x02\x01")],
        )
        r_txid, rcode, tc, ans_types = pr.decode_dns_response(pkt)
        self.assertEqual(r_txid, 0x1234)
        self.assertEqual(rcode, 0)
        self.assertFalse(tc)
        self.assertEqual(ans_types, (5, pr.QTYPE_A))

    def test_build_qname_for_delegation_and_txt(self):
        qname = pr.build_qname("delegation", 3, "example.net", "rxid")
        self.assertEqual(
            qname,
            "w.w.w.rxid.delegation3-ksk0zsk0ds0sig0tk1-delegationtrap.example.net",
        )
        self.assertEqual(pr.PARAM_SPECS["rrnum"].qtype, pr.QTYPE_TXT)
        self.assertEqual(pr.PARAM_SPECS["rrsize"].qtype, pr.QTYPE_TXT)
        self.assertEqual(pr.PARAM_SPECS["ksk"].qtype, pr.QTYPE_A)

    def test_binary_search_finds_exact_bound(self):
        host = pr.Host("TestResolver", "192.0.2.53", 53)
        sleeps = []

        def fake_query(_host, qname, qtype, _timeout):
            # Extract integer N from atkvec-ksk{N}zsk0...
            label = qname.split(".")[1]
            val = int(label.split("ksk")[1].split("zsk")[0])
            if val <= 17:
                return pr.QueryResult(rcode=pr.RCODE_NOERROR, answer_types=(pr.QTYPE_A,))
            return pr.QueryResult(rcode=2)  # SERVFAIL

        bound = pr.probe_parameter(
            host=host, param="ksk", domain="example.net",
            period=1.0, max_errors=2, query_fn=fake_query, sleep_fn=sleeps.append,
        )
        self.assertEqual(bound, 17)
        self.assertTrue(all(s == 1.0 for s in sleeps))

    def test_nsec_accepts_nxdomain_and_cname_requires_a(self):
        self.assertTrue(pr.is_probe_success("nsec", pr.QueryResult(rcode=pr.RCODE_NXDOMAIN)))
        self.assertFalse(pr.is_probe_success("ksk", pr.QueryResult(rcode=pr.RCODE_NXDOMAIN)))
        self.assertFalse(pr.is_probe_success("cname", pr.QueryResult(rcode=pr.RCODE_NOERROR, answer_types=(5,))))
        self.assertTrue(pr.is_probe_success("cname", pr.QueryResult(rcode=pr.RCODE_NOERROR, answer_types=(5, pr.QTYPE_A))))

    def test_load_hosts_csv_and_example_file(self):
        example = ROOT / "scripts" / "public_resolvers" / "resolvers.example.csv"
        hosts = pr.load_hosts_csv(example)
        self.assertEqual(len(hosts), 2)
        self.assertEqual(hosts[0], pr.Host("ExampleResolverA", "192.0.2.53", 53))
        self.assertEqual(hosts[1], pr.Host("ExampleResolverB", "198.51.100.53", 53))

    def test_rate_limit_guardrail_rejects_fast_period(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as ctx:
                pr.main(["--resolver", "192.0.2.53", "--domain", "example.net", "--period", "0.2", "--dry-run"])
        self.assertNotEqual(ctx.exception.code, 0)
        self.assertIn("--period", err.getvalue())

    def test_dry_run_succeeds_without_network(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            rc = pr.main([
                "--resolvers", str(ROOT / "scripts" / "public_resolvers" / "resolvers.example.csv"),
                "--domain", "example.net",
                "--params", "ksk,nsec,delegation",
                "--dry-run",
            ])
        self.assertEqual(rc, 0)
        self.assertIn("Domain: example.net", out.getvalue())

    def test_run_survey_writes_csv(self):
        host = pr.Host("TestResolver", "192.0.2.53", 53)

        def fake_query(_host, qname, qtype, _timeout):
            return pr.QueryResult(rcode=pr.RCODE_NOERROR, answer_types=(pr.QTYPE_A,))

        with tempfile.TemporaryDirectory() as tmp:
            out_csv = Path(tmp) / "out.csv"
            rows = pr.run_survey(
                hosts=[host], params=["ksk", "zsk"], domain="example.net",
                out_csv=out_csv, period=0.0, max_errors=1,
                query_fn=fake_query, sleep_fn=lambda _: None,
            )
            self.assertEqual(len(rows), 1)
            with out_csv.open(encoding="utf-8") as fh:
                parsed = list(csv.DictReader(fh))
            self.assertEqual(parsed, [{"Vendor": "TestResolver", "IP": "192.0.2.53", "KSK": "50", "ZSK": "50"}])


if __name__ == "__main__":
    unittest.main()
