#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test descriptor key expression labels and their display in walletdecodepsbt."""

from test_framework.address import address_to_scriptpubkey
from test_framework.blocktools import create_coinbase
from test_framework.descriptors import descsum_create
from test_framework.extendedkey import ExtendedPrivateKey
from test_framework.key import compute_xonly_pubkey
from test_framework.messages import COIN, CTxOut
from test_framework.psbt import PSBT, PSBT_IN_NON_WITNESS_UTXO, PSBT_IN_WITNESS_UTXO
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.wallet_util import bytes_to_wif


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
        self.test_taproot_multipath(a, b)
        self.test_locked_wallet()
        self.test_xonly_key_label()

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

    def test_taproot_multipath(self, a, b):
        self.log.info("Label a MuSig participant and a tapscript key on the receiving branch only")
        node = self.nodes[0]
        leaf = ExtendedPrivateKey.generate().pubkey()

        def descriptor(branch):
            return descsum_create(f"tr(musig({a.to_string()}/{branch}/*,{b.to_string()}/{branch}/*),pk({leaf.to_string()}/{branch}/*))")

        import_descriptors(self.wallet, [descriptor("<0;1>")])
        receiving, change = descriptor(0), descriptor(1)
        expr_a, expr_leaf = f"{a.to_string()}/0/*", f"{leaf.to_string()}/0/*"
        self.wallet.setkeylabel(receiving, expr_a, "participant")
        self.wallet.setkeylabel(receiving, expr_leaf, "recovery")
        receive_address, = node.deriveaddresses(receiving, [1, 1])
        change_address, = node.deriveaddresses(change, [1, 1])
        psbt = node.createpsbt([{"txid": "01" * 32, "vout": 0}], [{receive_address: 1}, {change_address: 1}])
        decoded = self.wallet.walletdecodepsbt(psbt)
        actual = decoded["outputs"][0].pop("key_labels")
        assert_equal(sorted(actual, key=lambda e: e["label"]), [
            label_entry(receiving, expr_a, a.derive_path("0/1").pubkey.get_bytes().hex(), "participant"),
            label_entry(receiving, expr_leaf, leaf.derive_path("0/1").pubkey.get_bytes().hex(), "recovery"),
        ])
        assert_equal(decoded, node.decodepsbt(psbt))

    def test_locked_wallet(self):
        self.log.info("Use the normalized public key expression from a locked wallet")
        node = self.nodes[0]
        node.createwallet(wallet_name="encrypted", passphrase="secret")
        wallet = node.get_wallet_rpc("encrypted")
        addr = wallet.getnewaddress(address_type="bech32")
        info = wallet.getaddressinfo(addr)
        desc = info["parent_desc"]
        expr = desc.removeprefix("wpkh(").split(")")[0]
        wallet.setkeylabel(desc, expr, "receiving")
        # The wallet can identify the prevout even when the PSBT omits it.
        block_hash, = self.generatetoaddress(node, 1, addr)
        coinbase = node.getblock(block_hash)["tx"][0]
        psbt = node.createpsbt([{"txid": coinbase, "vout": 0}], [{addr: 1}])
        expected = [label_entry(desc, expr, info["pubkey"], "receiving")]
        decoded = wallet.walletdecodepsbt(psbt)
        assert_equal(decoded["inputs"][0].pop("key_labels"), decoded["outputs"][0].pop("key_labels"), expected)
        assert_equal(decoded, node.decodepsbt(psbt))

        # Conflicting prevout information cannot identify a single input script.
        other_script = address_to_scriptpubkey(wallet.getnewaddress(address_type="bech32"))
        conflicting = PSBT.from_base64(psbt)
        conflicting.i[0].map[PSBT_IN_WITNESS_UTXO] = CTxOut(50 * COIN, other_script).serialize()
        for include_funding_transaction in [False, True]:
            if include_funding_transaction:
                conflicting.i[0].map[PSBT_IN_NON_WITNESS_UTXO] = bytes.fromhex(node.getrawtransaction(coinbase, False, block_hash))
            encoded = conflicting.to_base64()
            decoded = wallet.walletdecodepsbt(encoded)
            assert_equal(decoded["outputs"][0].pop("key_labels"), expected)
            assert_equal(decoded, node.decodepsbt(encoded))

    def test_xonly_key_label(self):
        self.log.info("Keep an x-only key label's public key stable across wallet reload")
        node = self.nodes[0]
        node.createwallet(wallet_name="xonly", blank=True)
        wallet = node.get_wallet_rpc("xonly")
        secret = (6).to_bytes(32, "big")
        xonly, negated = compute_xonly_pubkey(secret)
        assert negated  # The compressed public key for this WIF starts with 03.
        origin = "[deadbeef/7]"
        expr = origin + xonly.hex()
        desc = descsum_create(f"tr({expr})")
        private_desc = descsum_create(f"tr({origin}{bytes_to_wif(secret)})")
        result, = wallet.importdescriptors([{"desc": private_desc, "timestamp": "now"}])
        assert result["success"], result
        listed, = wallet.listdescriptors()["descriptors"]
        assert_equal(listed["desc"], desc)
        wallet.setkeylabel(desc, expr, "internal key")

        address, = node.deriveaddresses(desc)
        psbt = node.createpsbt([{"txid": "01" * 32, "vout": 0}], [{address: 1}])
        expected = [label_entry(desc, expr, "02" + xonly.hex(), "internal key")]
        assert_equal(wallet.walletdecodepsbt(psbt)["outputs"][0]["key_labels"], expected)
        wallet.unloadwallet()
        node.loadwallet("xonly")
        assert_equal(wallet.walletdecodepsbt(psbt)["outputs"][0]["key_labels"], expected)


if __name__ == "__main__":
    WalletKeyLabelsTest(__file__).main()
