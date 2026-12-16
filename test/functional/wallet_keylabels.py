#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test descriptor key expression labels."""

from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


def import_descriptors(wallet, descriptors):
    results = wallet.importdescriptors([{"desc": desc, "timestamp": "now", "range": [0, 1]} for desc in descriptors])
    assert all(result["success"] for result in results), results


class WalletKeyLabelsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.wallet_names = []
        self.extra_args = [["-keypool=2"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def run_test(self):
        node = self.nodes[0]
        node.createwallet(wallet_name="labels", disable_private_keys=True, blank=True)
        self.wallet = node.get_wallet_rpc("labels")
        # These keys swap order in the sorted multisig script between children 0 and 1.
        a, b = (ExtendedPrivateKey.from_seed(bytes([n]) * 32).pubkey() for n in (1, 2))
        expr_a, expr_b = f"{a.to_string()}/*", f"{b.to_string()}/*"
        desc_ab = descsum_create(f"wsh(sortedmulti(2,{expr_a},{expr_b}))")
        desc_ba = descsum_create(f"wsh(sortedmulti(2,{expr_b},{expr_a}))")
        import_descriptors(self.wallet, [desc_ab, desc_ba])

        self.log.info("Reject unknown and ambiguous selectors")
        assert_raises_rpc_error(-8, "Descriptor not found", self.wallet.setkeylabel, descsum_create(f"wpkh({expr_a})"), expr_a, "a")
        assert_raises_rpc_error(-8, "Key expression not found", self.wallet.setkeylabel, desc_ab, a.to_string(), "a")
        repeated = descsum_create(f"wsh(multi(2,{expr_a},{expr_a}))")
        import_descriptors(self.wallet, [repeated])
        assert_raises_rpc_error(-8, "Ambiguous key expression", self.wallet.setkeylabel, repeated, expr_a, "a")

        self.log.info("Label the same expression in two descriptors")
        assert_equal(self.wallet.setkeylabel(desc_ab, expr_a, ""), None)
        assert_equal(self.wallet.setkeylabel(desc_ab, expr_a, "primary"), None)
        assert_equal(self.wallet.setkeylabel(desc_ba, expr_a, "backup"), None)


if __name__ == "__main__":
    WalletKeyLabelsTest(__file__).main()
