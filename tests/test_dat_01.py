import unittest

import yaml

from helpers import fenced_blocks, read_control


def selector_matches(labels, selector):
    if not selector:
        return True
    return all(labels.get(k) == v for k, v in selector.get("matchLabels", {}).items())


def egress_allowed(policy, dest_labels, port, protocol):
    spec = policy["spec"]
    if "Egress" not in spec.get("policyTypes", []):
        return True
    for rule in spec.get("egress", []):
        peers = rule.get("to", [])
        peer_ok = not peers or any(
            ("podSelector" not in peer or selector_matches(dest_labels, peer["podSelector"]))
            and "namespaceSelector" not in peer
            for peer in peers
        )
        if not peer_ok:
            continue
        ports = rule.get("ports", [])
        port_ok = not ports or any(
            p.get("port") == port and p.get("protocol", "TCP") == protocol
            for p in ports
        )
        if port_ok:
            return True
    return False


class TestDat01HardenedPolicy(unittest.TestCase):
    def setUp(self):
        self.md = read_control("DAT-01-restrict-egress.md")
        self.hardened = self.md.split("**Hardened**", 1)[1]
        self.policy = yaml.safe_load(fenced_blocks(self.hardened, "yaml")[0])

    def test_egress_is_default_deny_and_proxy_only(self):
        spec = self.policy["spec"]
        self.assertEqual(spec["podSelector"]["matchLabels"], {"app": "agent-sandbox"})
        self.assertEqual(set(spec["policyTypes"]), {"Ingress", "Egress"})
        self.assertEqual(len(spec["egress"]), 1)
        rule = spec["egress"][0]
        self.assertEqual(
            rule["to"],
            [{"podSelector": {"matchLabels": {"app": "egress-proxy"}}}],
        )
        self.assertEqual(rule["ports"], [{"protocol": "TCP", "port": 3128}])

    def test_policy_denies_dns_and_unlisted_destinations(self):
        self.assertTrue(egress_allowed(self.policy, {"app": "egress-proxy"}, 3128, "TCP"))
        self.assertFalse(egress_allowed(self.policy, {"k8s-app": "kube-dns"}, 53, "UDP"))
        self.assertFalse(egress_allowed(self.policy, {"app": "attacker"}, 443, "TCP"))
        self.assertNotIn("kube-dns", yaml.safe_dump(self.policy))
        ports = [
            p.get("port")
            for rule in self.policy["spec"]["egress"]
            for p in rule.get("ports", [])
        ]
        self.assertNotIn(53, ports)

    def test_proxy_allowlist_denies_by_default(self):
        proxy_blocks = [
            b for b in fenced_blocks(self.hardened, "") if "http_access" in b
        ]
        self.assertEqual(len(proxy_blocks), 1)
        proxy = proxy_blocks[0]
        self.assertIn("http_access allow allowed_dst", proxy)
        self.assertIn("http_access deny all", proxy)
        self.assertLess(proxy.index("http_access allow"), proxy.index("http_access deny all"))

    def test_claim_matches_primary_source_about_coredns(self):
        self.assertIn(
            "https://kubernetes.io/docs/tasks/administer-cluster/dns-custom-nameservers/",
            self.md,
        )
        self.assertIn("CoreDNS forwards", self.md)
        self.assertIn("forward . /etc/resolv.conf", self.md)
        self.assertNotIn("DNS is pinned to the cluster resolver", self.md)
        self.assertNotIn("no unrestricted public resolution", self.md)


if __name__ == "__main__":
    unittest.main()
