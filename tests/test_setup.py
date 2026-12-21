"""Offline tests for the ordinary DNS setup check. No containers are started."""

from contextlib import redirect_stderr, redirect_stdout
import io
import json
import subprocess
import unittest
from unittest.mock import Mock, patch

from scripts import setup

BENIGN_AUTHORITY = "10.10.4.2"
MALICIOUS_AUTHORITY = "10.10.1.4"
RESOLVER = "10.10.2.3"
NAME = "sample.benign."


def response(name=NAME, flags="qr rd ra ad", signed=True,
             address=BENIGN_AUTHORITY, signer="benign."):
    answer = (
        ";; ->>HEADER<<- opcode: QUERY, status: NOERROR, id: 42\n"
        f";; flags: {flags}; QUERY: 1, ANSWER: {1 + int(signed)}\n\n"
        ";; ANSWER SECTION:\n"
        f"{name} 60 IN A {address}\n"
    )
    if signed:
        answer += f"{name} 60 IN RRSIG A 13 2 60 20270101000000 20260101000000 1 {signer} AA==\n"
    return answer


class Replies(unittest.TestCase):
    def test_validation_is_distinct_from_signature_delivery(self):
        self.assertTrue(setup.check_reply(response(), NAME, BENIGN_AUTHORITY,
                                          signed=True, signer="benign."))
        unverified = response(flags="qr rd ra")
        with self.assertRaisesRegex(setup.CheckError, "AD flag"):
            setup.check_reply(unverified, NAME, BENIGN_AUTHORITY,
                              signed=True, signer="benign.")
        self.assertFalse(setup.check_reply(unverified, NAME, BENIGN_AUTHORITY,
                                           signed=True, signer="benign.",
                                           require_ad=False))
        with self.assertRaisesRegex(setup.CheckError, "RRSIG"):
            setup.check_reply(response(signed=False), NAME, BENIGN_AUTHORITY,
                              signed=True, signer="benign.", require_ad=False)

    def test_reject_incorrect_answers(self):
        good = response()
        for bad in (good.replace("NOERROR", "NXDOMAIN"), good.replace("ra ad", "ad"),
                    good.replace("ra ad", "ra tc ad"), good.replace("ra ad", "ra cd ad"),
                    good.replace("sample.", "other."), good.replace("IN A ", "CH A "),
                    good.replace("RRSIG A", "RRSIG NS"), good.replace("1 benign.", "1 other."),
                    good.replace(BENIGN_AUTHORITY, "10.10.4.3"),
                    good.replace("ANSWER SECTION", "ADDITIONAL SECTION"), ""):
            with self.subTest(reply=bad), self.assertRaises(setup.CheckError):
                setup.check_reply(bad, NAME, BENIGN_AUTHORITY,
                                  signed=True, signer="benign.")

    def test_reject_ad_and_signatures_in_unsigned_zone(self):
        for reply in (response(signed=False), response(flags="qr rd ra")):
            with self.assertRaisesRegex(setup.CheckError, "unsigned"):
                setup.check_reply(reply, NAME, BENIGN_AUTHORITY, signed=False)

    def test_client_queries_both_authorities_without_attack_syntax(self):
        def dig(*args, **kwargs):
            self.assertEqual(args[:4], ("exec", "-T", "client", "dig"))
            qname = args[5]
            label, zone_dot = qname.split(".", 1)
            # No hyphenated attack syntax in the label.
            self.assertNotIn("-", label)
            signed = zone_dot != "nodnssec."
            self.assertIn("+dnssec" if signed else "+nodnssec", args)
            address = MALICIOUS_AUTHORITY if zone_dot == "test." else BENIGN_AUTHORITY
            direct = args[4] == f"@{address}"
            self.assertIn("+norecurse" if direct else "+recurse", args)
            flags = "qr aa" if direct else "qr rd ra" + (" ad" if signed else "")
            return response(qname, flags, signed, address=address, signer=zone_dot)

        compose = Mock(side_effect=dig)
        with redirect_stdout(io.StringIO()):
            ad = setup.check_dns(compose, RESOLVER, BENIGN_AUTHORITY, MALICIOUS_AUTHORITY,
                                 require_ad=True)
        self.assertEqual(ad, {"benign": True, "test": True})
        targets = [(c.args[4], c.args[5]) for c in compose.call_args_list]
        self.assertEqual(
            [t for t, _ in targets],
            [f"@{BENIGN_AUTHORITY}", f"@{RESOLVER}",
             f"@{BENIGN_AUTHORITY}", f"@{RESOLVER}",
             f"@{MALICIOUS_AUTHORITY}", f"@{RESOLVER}"],
        )
        for i, zone in ((0, "nodnssec"), (2, "benign"), (4, "test")):
            self.assertTrue(targets[i][1].endswith(f".{zone}."))
            self.assertEqual(targets[i][1], targets[i + 1][1])

    def test_custom_malicious_zone_is_supported(self):
        def dig(*args, **kwargs):
            qname = args[5]
            zone_dot = qname.split(".", 1)[1]
            signed = zone_dot != "nodnssec."
            address = MALICIOUS_AUTHORITY if zone_dot == "trap." else BENIGN_AUTHORITY
            direct = args[4] == f"@{address}"
            flags = "qr aa" if direct else "qr rd ra" + (" ad" if signed else "")
            return response(qname, flags, signed, address=address, signer=zone_dot)

        compose = Mock(side_effect=dig)
        with redirect_stdout(io.StringIO()):
            ad = setup.check_dns(compose, RESOLVER, BENIGN_AUTHORITY, MALICIOUS_AUTHORITY,
                                 malicious_zone="trap", require_ad=True)
        self.assertEqual(ad, {"benign": True, "trap": True})

    def test_timeout_is_bounded(self):
        compose = Mock(side_effect=subprocess.TimeoutExpired("dig", 8))
        with patch.object(setup.time, "monotonic", side_effect=[0, 1, 31]), \
                patch.object(setup.time, "sleep") as sleep, \
                self.assertRaisesRegex(setup.CheckError, "benign authority, nodnssec: client timed out"):
            setup.check_dns(compose, RESOLVER, BENIGN_AUTHORITY, MALICIOUS_AUTHORITY,
                            require_ad=True)
        sleep.assert_called_once_with(1)
        self.assertEqual(compose.call_count, 2)

    def test_bad_response_fails_immediately(self):
        compose = Mock(return_value=response().replace("NOERROR", "NXDOMAIN"))
        with self.assertRaisesRegex(setup.CheckError, "NXDOMAIN"):
            setup.check_dns(compose, RESOLVER, BENIGN_AUTHORITY, MALICIOUS_AUTHORITY,
                            require_ad=True)
        self.assertEqual(compose.call_count, 1)


class Lifecycle(unittest.TestCase):
    def setUp(self):
        self.commands = []
        self.images = {setup.TOOLS_IMAGE, "retrap-example"}
        self.output = io.StringIO()
        self.internal = True

    def docker(self, cmd, **kwargs):
        if cmd[1:3] == ["image", "inspect"]:
            return subprocess.CompletedProcess(cmd, int(cmd[-1] not in self.images),
                                               stderr="No such image")
        self.commands.append(cmd)
        self.assertEqual(kwargs["env"]["RESOLVER"], "example")
        self.assertIn("compose.check.yaml", cmd)
        config = {"networks": {"poc_net": {"internal": self.internal}}, "services": {
            "resolver": {"image": "retrap-example", "networks": {
                "poc_net": {"ipv4_address": RESOLVER}}},
            "client": {"image": setup.TOOLS_IMAGE},
            "benign_authority": {"networks": {"poc_net": {"ipv4_address": BENIGN_AUTHORITY}}},
            "malicious_authority": {"networks": {"poc_net": {"ipv4_address": MALICIOUS_AUTHORITY}}},
        }}
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(config))

    def invoke(self, *args, failure=None, ad_by_zone=None):
        if ad_by_zone is None:
            ad_by_zone = {"benign": True, "test": True}
        with patch.object(setup.subprocess, "run", self.docker), \
                patch.object(setup, "check_dns", return_value=ad_by_zone, side_effect=failure), \
                patch.dict(setup.os.environ, {"RESOLVER": "example"}), \
                redirect_stdout(self.output), redirect_stderr(self.output):
            return setup.main(list(args))

    def test_custom_image_does_not_need_registration(self):
        self.assertEqual(self.invoke("--no-build"), 0)
        self.assertIn("example: OK", self.output.getvalue())
        self.assertIn("Setup complete; exiting gracefully", self.output.getvalue())
        up = [c for c in self.commands if "up" in c]
        self.assertEqual(len(up), 2)
        self.assertEqual(up[0][-3:], ["client", "benign_authority", "malicious_authority"])
        self.assertEqual(up[1][-1], "resolver")
        self.assertTrue(all("--no-build" in c and "never" in c for c in up))
        self.assertIn("down", self.commands[-1])

    def test_cleanup_on_failure_includes_optional_root(self):
        self.assertEqual(
            self.invoke("--no-build", "--root", failure=setup.CheckError("wrong address")),
            1,
        )
        self.assertIn("wrong address", self.output.getvalue())
        self.assertTrue(any("root_authority" in c for c in self.commands))
        self.assertIn("down", self.commands[-1])
        self.assertEqual(len({c[c.index("-p") + 1] for c in self.commands}), 1)

    def test_missing_image_never_builds_or_starts(self):
        self.images.remove("retrap-example")
        self.assertEqual(self.invoke("--no-build"), 1)
        self.assertIn("missing local images: retrap-example", self.output.getvalue())
        self.assertEqual(len(self.commands), 1)
        self.assertIn("config", self.commands[0])

    def test_engine_error_is_not_a_missing_image(self):
        failed = subprocess.CompletedProcess([], 1, stderr="Cannot connect to Docker")
        with patch.object(setup.subprocess, "run", return_value=failed), \
                self.assertRaisesRegex(setup.CheckError, "Cannot connect"):
            setup.local_image("retrap-example")

    def test_network_must_be_internal(self):
        self.internal = False
        self.assertEqual(self.invoke("--no-build"), 1)
        self.assertIn("internal network", self.output.getvalue())
        self.assertEqual(len(self.commands), 1)

    def test_source_build_builds_tools_and_resolver(self):
        self.images.clear()
        self.assertEqual(self.invoke(), 0)
        builds = [c[c.index("build") + 1:] for c in self.commands if "build" in c]
        self.assertEqual(builds, [["resolver", "client"]])

    def test_relaxed_mode_prints_unconfirmed_zones(self):
        self.assertEqual(
            self.invoke("--no-build", "--allow-no-ad",
                        ad_by_zone={"benign": False, "test": True}),
            0,
        )
        self.assertIn("DNSSEC validation unconfirmed on benign, AD=0", self.output.getvalue())


if __name__ == "__main__":
    unittest.main()
