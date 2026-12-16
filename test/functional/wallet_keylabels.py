#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test descriptor key expression labels and their display in walletdecodepsbt."""

from test_framework.address import address_to_scriptpubkey
from test_framework.blocktools import create_coinbase
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.psbt import PSBT, PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_WITNESS_UTXO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


def import_descriptors(wallet, descriptors):
    results = wallet.importdescriptors([{"desc": desc, "timestamp": "now", "range": [0, 1]} for desc in descriptors])
    assert all(result["success"] for result in results), results


def label_entry(descriptor, expression, pubkey, label):
    return {"descriptor": descriptor, "key_expression": expression, "pubkey": pubkey, "label": label}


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
        self.test_sortedmulti(a, b)

    def test_sortedmulti(self, a, b):
        node = self.nodes[0]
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

        second = "Clé\x00de secours"
        if self.options.usecli:
            # bitcoin-cli accepts embedded NUL on stdin.
            self.wallet("-stdin", input=second).setkeylabel(desc_ab, expr_b)
        else:
            self.wallet.setkeylabel(desc_ab, expr_b, second)
        self.wallet.unloadwallet()
        node.loadwallet("labels")

        self.log.info("Match both labeled descriptors across a change in sorted key order")
        node.createwallet(wallet_name="other", disable_private_keys=True, blank=True)
        other = node.get_wallet_rpc("other")
        import_descriptors(other, [desc_ab, desc_ba])
        addresses = node.deriveaddresses(desc_ab, [0, 1])
        assert_equal(addresses, node.deriveaddresses(desc_ba, [0, 1]))

        # Supply only the funding output (v2) or funding transaction (v0).
        # Both the key origins and the witness script are absent.
        funding = create_coinbase(height=1, script_pubkey=address_to_scriptpubkey(addresses[0]), nValue=2)
        psbts = []
        for version in [0, 2]:
            psbt = PSBT.from_base64(node.createpsbt(
                [{"txid": funding.txid_hex, "vout": 0}], [{addresses[1]: 1}], psbt_version=version,
            ))
            if version == 0:
                psbt.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = funding.serialize()
            else:
                psbt.i[0].map[PSBT_IN_WITNESS_UTXO] = funding.vout[0].serialize()
            psbts.append(psbt.to_base64())

        def check_labels(second_label, include_backup):
            expected = []
            for index in [0, 1]:
                pub_a = a.derive_path(str(index)).pubkey.get_bytes().hex()
                pub_b = b.derive_path(str(index)).pubkey.get_bytes().hex()
                entries = [
                    label_entry(desc_ab, expr_a, pub_a, "primary"),
                    label_entry(desc_ab, expr_b, pub_b, second_label),
                ]
                if include_backup:
                    entries.append(label_entry(desc_ba, expr_a, pub_a, "backup"))
                expected.append(entries)
            for psbt in psbts:
                annotated = self.wallet.walletdecodepsbt(psbt)
                for field, entries in zip(["inputs", "outputs"], expected, strict=True):
                    actual = annotated[field][0].pop("key_labels")
                    assert_equal(sorted(actual, key=lambda e: e["label"]), sorted(entries, key=lambda e: e["label"]))
                assert_equal(annotated, node.decodepsbt(psbt), other.walletdecodepsbt(psbt))

        check_labels(second, include_backup=True)

        self.log.info("Reload after changing one label and clearing another")
        self.wallet.setkeylabel(desc_ab, expr_b, "renamed")
        self.wallet.setkeylabel(desc_ba, expr_a, "")
        self.wallet.unloadwallet()
        node.loadwallet("labels")
        check_labels("renamed", include_backup=False)
        self.wallet.setkeylabel(desc_ab, expr_a, "")
        self.wallet.setkeylabel(desc_ab, expr_b, "")
        for psbt in psbts:
            assert_equal(self.wallet.walletdecodepsbt(psbt), node.decodepsbt(psbt))


if __name__ == "__main__":
    WalletKeyLabelsTest(__file__).main()
