// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <rpc/psbt.h>

#include <base58.h>
#include <consensus/amount.h>
#include <core_io.h>
#include <crypto/common.h>
#include <crypto/hex_base.h>
#include <policy/feerate.h>
#include <primitives/transaction.h>
#include <psbt.h>
#include <pubkey.h>
#include <rpc/protocol.h>
#include <rpc/rawtransaction_util.h>
#include <rpc/request.h>
#include <rpc/util.h>
#include <script/keyorigin.h>
#include <script/script.h>
#include <streams.h>
#include <tinyformat.h>
#include <uint256.h>
#include <univalue.h>
#include <util/bip32.h>
#include <util/check.h>
#include <util/result.h>
#include <util/translation.h>
#include <util/vector.h>

#include <bitset>
#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

static RPCResult DecodePSBTInputs(const std::vector<RPCResult>& extra_fields)
{
    return {
        RPCResult::Type::ARR, "inputs", "",
        {
            {RPCResult::Type::OBJ, "", "", Cat(
            {
                {RPCResult::Type::OBJ, "non_witness_utxo", /*optional=*/true, "Decoded network transaction for non-witness UTXOs",
                    TxDoc({.elision_mode = ElisionMode::WithSummary, .elision_summary = "The layout is the same as the output of decoderawtransaction."})
                },
                {RPCResult::Type::OBJ, "witness_utxo", /*optional=*/true, "Transaction output for witness UTXOs",
                {
                    {RPCResult::Type::NUM, "amount", "The value in " + CURRENCY_UNIT},
                    {RPCResult::Type::OBJ, "scriptPubKey", "",
                    {
                        {RPCResult::Type::STR, "asm", "Disassembly of the output script"},
                        {RPCResult::Type::STR, "desc", "Inferred descriptor for the output"},
                        {RPCResult::Type::STR_HEX, "hex", "The raw output script bytes, hex-encoded"},
                        {RPCResult::Type::STR, "type", "The type, eg 'pubkeyhash'"},
                        {RPCResult::Type::STR, "address", /*optional=*/true, "The Bitcoin address (only if a well-defined address exists)"},
                    }},
                }},
                {RPCResult::Type::OBJ_DYN, "partial_signatures", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR, "pubkey", "The public key and signature that corresponds to it."},
                }},
                {RPCResult::Type::STR, "sighash", /*optional=*/true, "The sighash type to be used"},
                {RPCResult::Type::OBJ, "redeem_script", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR, "asm", "Disassembly of the redeem script"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw redeem script bytes, hex-encoded"},
                    {RPCResult::Type::STR, "type", "The type, eg 'pubkeyhash'"},
                }},
                {RPCResult::Type::OBJ, "witness_script", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR, "asm", "Disassembly of the witness script"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw witness script bytes, hex-encoded"},
                    {RPCResult::Type::STR, "type", "The type, eg 'pubkeyhash'"},
                }},
                {RPCResult::Type::ARR, "bip32_derivs", /*optional=*/true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "pubkey", "The public key with the derivation path as the value."},
                        {RPCResult::Type::STR, "master_fingerprint", "The fingerprint of the master key"},
                        {RPCResult::Type::STR, "path", "The path"},
                    }},
                }},
                {RPCResult::Type::OBJ, "final_scriptSig", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR, "asm", "Disassembly of the final signature script"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw final signature script bytes, hex-encoded"},
                }},
                {RPCResult::Type::ARR, "final_scriptwitness", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR_HEX, "", "hex-encoded witness data (if any)"},
                }},
                {RPCResult::Type::OBJ_DYN, "ripemd160_preimages", /*optional=*/ true, "",
                {
                    {RPCResult::Type::STR, "hash", "The hash and preimage that corresponds to it."},
                }},
                {RPCResult::Type::OBJ_DYN, "sha256_preimages", /*optional=*/ true, "",
                {
                    {RPCResult::Type::STR, "hash", "The hash and preimage that corresponds to it."},
                }},
                {RPCResult::Type::OBJ_DYN, "hash160_preimages", /*optional=*/ true, "",
                {
                    {RPCResult::Type::STR, "hash", "The hash and preimage that corresponds to it."},
                }},
                {RPCResult::Type::OBJ_DYN, "hash256_preimages", /*optional=*/ true, "",
                {
                    {RPCResult::Type::STR, "hash", "The hash and preimage that corresponds to it."},
                }},
                {RPCResult::Type::STR_HEX, "previous_txid", /*optional=*/true, "TXID of the transaction containing the output being spent by this input"},
                {RPCResult::Type::NUM, "previous_vout", /*optional=*/true, "Index of the output being spent"},
                {RPCResult::Type::NUM, "sequence", /*optional=*/true, "Sequence number for this input"},
                {RPCResult::Type::NUM, "time_locktime", /*optional=*/true, "Time-based locktime required for this input"},
                {RPCResult::Type::NUM, "height_locktime", /*optional=*/true, "Height-based locktime required for this input"},
                {RPCResult::Type::STR_HEX, "taproot_key_path_sig", /*optional=*/ true, "hex-encoded signature for the Taproot key path spend"},
                {RPCResult::Type::ARR, "taproot_script_path_sigs", /*optional=*/ true, "",
                {
                    {RPCResult::Type::OBJ, "signature", /*optional=*/ true, "The signature for the pubkey and leaf hash combination",
                    {
                        {RPCResult::Type::STR, "pubkey", "The x-only pubkey for this signature"},
                        {RPCResult::Type::STR, "leaf_hash", "The leaf hash for this signature"},
                        {RPCResult::Type::STR, "sig", "The signature itself"},
                    }},
                }},
                {RPCResult::Type::ARR, "taproot_scripts", /*optional=*/ true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "script", "A leaf script"},
                        {RPCResult::Type::NUM, "leaf_ver", "The version number for the leaf script"},
                        {RPCResult::Type::ARR, "control_blocks", "The control blocks for this script",
                        {
                            {RPCResult::Type::STR_HEX, "control_block", "A hex-encoded control block for this script"},
                        }},
                    }},
                }},
                {RPCResult::Type::ARR, "taproot_bip32_derivs", /*optional=*/ true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "pubkey", "The x-only public key this path corresponds to"},
                        {RPCResult::Type::STR, "master_fingerprint", "The fingerprint of the master key"},
                        {RPCResult::Type::STR, "path", "The path"},
                        {RPCResult::Type::ARR, "leaf_hashes", "The hashes of the leaves this pubkey appears in",
                        {
                            {RPCResult::Type::STR_HEX, "hash", "The hash of a leaf this pubkey appears in"},
                        }},
                    }},
                }},
                {RPCResult::Type::STR_HEX, "taproot_internal_key", /*optional=*/ true, "The hex-encoded Taproot x-only internal key"},
                {RPCResult::Type::STR_HEX, "taproot_merkle_root", /*optional=*/ true, "The hex-encoded Taproot merkle root"},
                {RPCResult::Type::ARR, "musig2_participant_pubkeys", /*optional=*/true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "aggregate_pubkey", "The compressed aggregate public key for which the participants create."},
                        {RPCResult::Type::ARR, "participant_pubkeys", "",
                        {
                            {RPCResult::Type::STR_HEX, "pubkey", "The compressed public keys that are aggregated for aggregate_pubkey."},
                        }},
                    }},
                }},
                {RPCResult::Type::ARR, "musig2_pubnonces", /*optional=*/true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "participant_pubkey", "The compressed public key of the participant that created this pubnonce."},
                        {RPCResult::Type::STR_HEX, "aggregate_pubkey", "The compressed aggregate public key for which this pubnonce is for."},
                        {RPCResult::Type::STR_HEX, "leaf_hash", /*optional=*/true, "The hash of the leaf script that contains the aggregate pubkey being signed for. Omitted when signing for the internal key."},
                        {RPCResult::Type::STR_HEX, "pubnonce", "The public nonce itself."},
                    }},
                }},
                {RPCResult::Type::ARR, "musig2_partial_sigs", /*optional=*/true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "participant_pubkey", "The compressed public key of the participant that created this partial signature."},
                        {RPCResult::Type::STR_HEX, "aggregate_pubkey", "The compressed aggregate public key for which this partial signature is for."},
                        {RPCResult::Type::STR_HEX, "leaf_hash", /*optional=*/true, "The hash of the leaf script that contains the aggregate pubkey being signed for. Omitted when signing for the internal key."},
                        {RPCResult::Type::STR_HEX, "partial_sig", "The partial signature itself."},
                    }},
                }},
                {RPCResult::Type::OBJ_DYN, "unknown", /*optional=*/ true, "The unknown input fields",
                {
                    {RPCResult::Type::STR_HEX, "key", "(key-value pair) An unknown key-value pair"},
                }},
                {RPCResult::Type::ARR, "proprietary", /*optional=*/true, "The input proprietary map",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "identifier", "The hex string for the proprietary identifier"},
                        {RPCResult::Type::NUM, "subtype", "The number for the subtype"},
                        {RPCResult::Type::STR_HEX, "key", "The hex for the key"},
                        {RPCResult::Type::STR_HEX, "value", "The hex for the value"},
                    }},
                }},
            }, extra_fields)},
        }
    };
}

static RPCResult DecodePSBTOutputs(const std::vector<RPCResult>& extra_fields)
{
    return {
        RPCResult::Type::ARR, "outputs", "",
        {
            {RPCResult::Type::OBJ, "", "", Cat(
            {
                {RPCResult::Type::OBJ, "redeem_script", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR, "asm", "Disassembly of the redeem script"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw redeem script bytes, hex-encoded"},
                    {RPCResult::Type::STR, "type", "The type, eg 'pubkeyhash'"},
                }},
                {RPCResult::Type::OBJ, "witness_script", /*optional=*/true, "",
                {
                    {RPCResult::Type::STR, "asm", "Disassembly of the witness script"},
                    {RPCResult::Type::STR_HEX, "hex", "The raw witness script bytes, hex-encoded"},
                    {RPCResult::Type::STR, "type", "The type, eg 'pubkeyhash'"},
                }},
                {RPCResult::Type::ARR, "bip32_derivs", /*optional=*/true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "pubkey", "The public key this path corresponds to"},
                        {RPCResult::Type::STR, "master_fingerprint", "The fingerprint of the master key"},
                        {RPCResult::Type::STR, "path", "The path"},
                    }},
                }},
                {RPCResult::Type::NUM, "amount", /* optional=*/ true, "The amount (nValue) for this output"},
                {RPCResult::Type::OBJ, "script", /* optional=*/ true, "The output script (scriptPubKey) for this output",
                    ElideGroup(ScriptPubKeyDoc(), "The layout is the same as the output of scriptPubKeys in decoderawtransaction."),
                },
                {RPCResult::Type::STR_HEX, "taproot_internal_key", /*optional=*/ true, "The hex-encoded Taproot x-only internal key"},
                {RPCResult::Type::ARR, "taproot_tree", /*optional=*/ true, "The tuples that make up the Taproot tree, in depth first search order",
                {
                    {RPCResult::Type::OBJ, "tuple", /*optional=*/ true, "A single leaf script in the taproot tree",
                    {
                        {RPCResult::Type::NUM, "depth", "The depth of this element in the tree"},
                        {RPCResult::Type::NUM, "leaf_ver", "The version of this leaf"},
                        {RPCResult::Type::STR, "script", "The hex-encoded script itself"},
                    }},
                }},
                {RPCResult::Type::ARR, "taproot_bip32_derivs", /*optional=*/ true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR, "pubkey", "The x-only public key this path corresponds to"},
                        {RPCResult::Type::STR, "master_fingerprint", "The fingerprint of the master key"},
                        {RPCResult::Type::STR, "path", "The path"},
                        {RPCResult::Type::ARR, "leaf_hashes", "The hashes of the leaves this pubkey appears in",
                        {
                            {RPCResult::Type::STR_HEX, "hash", "The hash of a leaf this pubkey appears in"},
                        }},
                    }},
                }},
                {RPCResult::Type::ARR, "musig2_participant_pubkeys", /*optional=*/true, "",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "aggregate_pubkey", "The compressed aggregate public key for which the participants create."},
                        {RPCResult::Type::ARR, "participant_pubkeys", "",
                        {
                            {RPCResult::Type::STR_HEX, "pubkey", "The compressed public keys that are aggregated for aggregate_pubkey."},
                        }},
                    }},
                }},
                {RPCResult::Type::OBJ_DYN, "unknown", /*optional=*/true, "The unknown output fields",
                {
                    {RPCResult::Type::STR_HEX, "key", "(key-value pair) An unknown key-value pair"},
                }},
                {RPCResult::Type::ARR, "proprietary", /*optional=*/true, "The output proprietary map",
                {
                    {RPCResult::Type::OBJ, "", "",
                    {
                        {RPCResult::Type::STR_HEX, "identifier", "The hex string for the proprietary identifier"},
                        {RPCResult::Type::NUM, "subtype", "The number for the subtype"},
                        {RPCResult::Type::STR_HEX, "key", "The hex for the key"},
                        {RPCResult::Type::STR_HEX, "value", "The hex for the value"},
                    }},
                }},
            }, extra_fields)},
        }
    };
}

RPCResult DecodePSBTDoc(const std::vector<RPCResult>& extra_fields)
{
    return RPCResult{
        RPCResult::Type::OBJ, "", "",
        {
            {RPCResult::Type::OBJ, "tx", /*optional=*/true, "The decoded network-serialized unsigned transaction.",
                TxDoc({.elision_mode = ElisionMode::WithSummary, .elision_summary = "The layout is the same as the output of decoderawtransaction."})
            },
            {RPCResult::Type::ARR, "global_xpubs", "",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR, "xpub", "The extended public key this path corresponds to"},
                    {RPCResult::Type::STR_HEX, "master_fingerprint", "The fingerprint of the master key"},
                    {RPCResult::Type::STR, "path", "The path"},
                }},
            }},
            {RPCResult::Type::NUM, "tx_version", /* optional */ true, "The version number of the unsigned transaction. Not to be confused with PSBT version"},
            {RPCResult::Type::NUM, "fallback_locktime", /* optional */ true, "The locktime to fallback to if no inputs specify a required locktime."},
            {RPCResult::Type::NUM, "input_count", /* optional */ true, "The number of inputs in this psbt"},
            {RPCResult::Type::NUM, "output_count", /* optional */ true, "The number of outputs in this psbt."},
            {RPCResult::Type::BOOL, "inputs_modifiable", /* optional */ true, "Whether inputs can be modified"},
            {RPCResult::Type::BOOL, "outputs_modifiable", /* optional */ true, "Whether outputs can be modified"},
            {RPCResult::Type::BOOL, "has_sighash_single", /* optional */ true, "Whether this PSBT has SIGHASH_SINGLE inputs"},
            {RPCResult::Type::NUM, "psbt_version", /* optional */ true, "The PSBT version number. Not to be confused with the unsigned transaction version"},
            {RPCResult::Type::ARR, "proprietary", "The global proprietary map",
            {
                {RPCResult::Type::OBJ, "", "",
                {
                    {RPCResult::Type::STR_HEX, "identifier", "The hex string for the proprietary identifier"},
                    {RPCResult::Type::NUM, "subtype", "The number for the subtype"},
                    {RPCResult::Type::STR_HEX, "key", "The hex for the key"},
                    {RPCResult::Type::STR_HEX, "value", "The hex for the value"},
                }},
            }},
            {RPCResult::Type::OBJ_DYN, "unknown", "The unknown global fields",
            {
                 {RPCResult::Type::STR_HEX, "key", "(key-value pair) An unknown key-value pair"},
            }},
            DecodePSBTInputs(extra_fields),
            DecodePSBTOutputs(extra_fields),
            {RPCResult::Type::STR_AMOUNT, "fee", /*optional=*/true, "The transaction fee paid if all UTXOs slots in the PSBT have been filled."},
        }
    };
}

PartiallySignedTransaction ParsePSBT(const std::string& base64)
{
    auto psbt = DecodeBase64PSBT(base64);
    if (!psbt) {
        throw JSONRPCError(RPC_DESERIALIZATION_ERROR, strprintf("TX decode failed %s", util::ErrorString(psbt).original));
    }
    return std::move(*psbt);
}

UniValue PSBTToUniv(const PartiallySignedTransaction& psbtx, PSBTKeyLabels labels)
{
    UniValue result(UniValue::VOBJ);

    if (psbtx.GetVersion() < 2) {
        // Add the decoded tx
        UniValue tx_univ(UniValue::VOBJ);
        TxToUniv(CTransaction(*CHECK_NONFATAL(psbtx.GetUnsignedTx())), /*block_hash=*/uint256(), /*entry=*/tx_univ, /*include_hex=*/false);
        result.pushKV("tx", std::move(tx_univ));
    }

    // Add the global xpubs
    UniValue global_xpubs(UniValue::VARR);
    for (std::pair<KeyOriginInfo, std::set<CExtPubKey>> xpub_pair : psbtx.m_xpubs) {
        for (auto& xpub : xpub_pair.second) {
            std::vector<unsigned char> ser_xpub;
            VectorWriter{ser_xpub, 0, xpub.version, xpub};

            UniValue keypath(UniValue::VOBJ);
            keypath.pushKV("xpub", EncodeBase58Check(ser_xpub));
            keypath.pushKV("master_fingerprint", HexStr(xpub_pair.first.fingerprint));
            keypath.pushKV("path", WriteHDKeypath(xpub_pair.first.path));
            global_xpubs.push_back(std::move(keypath));
        }
    }
    result.pushKV("global_xpubs", std::move(global_xpubs));

    // Add PSBTv2 stuff
    if (psbtx.GetVersion() >= 2) {
        result.pushKV("tx_version", psbtx.tx_version);
        if (psbtx.fallback_locktime.has_value()) {
            result.pushKV("fallback_locktime", static_cast<uint64_t>(*psbtx.fallback_locktime));
        }
        result.pushKV("input_count", (uint64_t)psbtx.inputs.size());
        result.pushKV("output_count", (uint64_t)psbtx.outputs.size());
        if (psbtx.m_tx_modifiable.has_value()) {
            result.pushKV("inputs_modifiable", psbtx.m_tx_modifiable->test(0));
            result.pushKV("outputs_modifiable", psbtx.m_tx_modifiable->test(1));
            result.pushKV("has_sighash_single", psbtx.m_tx_modifiable->test(2));
        }
    }

    // PSBT version
    result.pushKV("psbt_version", psbtx.GetVersion());

    // Proprietary
    UniValue proprietary(UniValue::VARR);
    for (const auto& entry : psbtx.m_proprietary) {
        UniValue this_prop(UniValue::VOBJ);
        this_prop.pushKV("identifier", HexStr(entry.identifier));
        this_prop.pushKV("subtype", entry.subtype);
        this_prop.pushKV("key", HexStr(entry.key));
        this_prop.pushKV("value", HexStr(entry.value));
        proprietary.push_back(std::move(this_prop));
    }
    result.pushKV("proprietary", std::move(proprietary));

    // Unknown data
    UniValue unknowns(UniValue::VOBJ);
    for (auto [key, value] : psbtx.unknown) {
        unknowns.pushKVEnd(HexStr(key), HexStr(value));
    }
    result.pushKV("unknown", std::move(unknowns));

    // inputs
    CAmount total_in = 0;
    bool have_all_utxos = true;
    UniValue inputs(UniValue::VARR);
    for (unsigned int i = 0; i < psbtx.inputs.size(); ++i) {
        const PSBTInput& input = psbtx.inputs[i];
        UniValue in(UniValue::VOBJ);
        // UTXOs
        bool have_a_utxo = false;
        CTxOut txout;
        if (!input.witness_utxo.IsNull()) {
            txout = input.witness_utxo;

            UniValue o(UniValue::VOBJ);
            ScriptToUniv(txout.scriptPubKey, /*out=*/o, /*include_hex=*/true, /*include_address=*/true);

            UniValue out(UniValue::VOBJ);
            out.pushKV("amount", ValueFromAmount(txout.nValue));
            out.pushKV("scriptPubKey", std::move(o));

            in.pushKV("witness_utxo", std::move(out));

            have_a_utxo = true;
        }
        if (input.non_witness_utxo) {
            txout = input.non_witness_utxo->vout[input.prev_out];

            UniValue non_wit(UniValue::VOBJ);
            TxToUniv(*input.non_witness_utxo, /*block_hash=*/uint256(), /*entry=*/non_wit, /*include_hex=*/false);
            in.pushKV("non_witness_utxo", std::move(non_wit));

            have_a_utxo = true;
        }
        if (have_a_utxo) {
            if (MoneyRange(txout.nValue) && MoneyRange(total_in + txout.nValue)) {
                total_in += txout.nValue;
            } else {
                // Hack to just not show fee later
                have_all_utxos = false;
            }
        } else {
            have_all_utxos = false;
        }

        // Partial sigs
        if (!input.partial_sigs.empty()) {
            UniValue partial_sigs(UniValue::VOBJ);
            for (const auto& sig : input.partial_sigs) {
                partial_sigs.pushKV(HexStr(sig.second.first), HexStr(sig.second.second));
            }
            in.pushKV("partial_signatures", std::move(partial_sigs));
        }

        // Sighash
        if (input.sighash_type != std::nullopt) {
            in.pushKV("sighash", SighashToStr(*input.sighash_type));
        }

        // Redeem script and witness script
        if (!input.redeem_script.empty()) {
            UniValue r(UniValue::VOBJ);
            ScriptToUniv(input.redeem_script, /*out=*/r);
            in.pushKV("redeem_script", std::move(r));
        }
        if (!input.witness_script.empty()) {
            UniValue r(UniValue::VOBJ);
            ScriptToUniv(input.witness_script, /*out=*/r);
            in.pushKV("witness_script", std::move(r));
        }

        // keypaths
        if (!input.hd_keypaths.empty()) {
            UniValue keypaths(UniValue::VARR);
            for (auto entry : input.hd_keypaths) {
                UniValue keypath(UniValue::VOBJ);
                keypath.pushKV("pubkey", HexStr(entry.first));

                keypath.pushKV("master_fingerprint", strprintf("%08x", ReadBE32(entry.second.fingerprint.data())));
                keypath.pushKV("path", WriteHDKeypath(entry.second.path));
                keypaths.push_back(std::move(keypath));
            }
            in.pushKV("bip32_derivs", std::move(keypaths));
        }

        // Final scriptSig and scriptwitness
        if (!input.final_script_sig.empty()) {
            UniValue scriptsig(UniValue::VOBJ);
            scriptsig.pushKV("asm", ScriptToAsmStr(input.final_script_sig, true));
            scriptsig.pushKV("hex", HexStr(input.final_script_sig));
            in.pushKV("final_scriptSig", std::move(scriptsig));
        }
        if (!input.final_script_witness.empty()) {
            UniValue txinwitness(UniValue::VARR);
            for (const auto item : input.final_script_witness) {
                txinwitness.push_back(HexStr(item));
            }
            in.pushKV("final_scriptwitness", std::move(txinwitness));
        }

        // Ripemd160 hash preimages
        if (!input.ripemd160_preimages.empty()) {
            UniValue ripemd160_preimages(UniValue::VOBJ);
            for (const auto& [hash, preimage] : input.ripemd160_preimages) {
                ripemd160_preimages.pushKVEnd(HexStr(hash), HexStr(preimage));
            }
            in.pushKV("ripemd160_preimages", std::move(ripemd160_preimages));
        }

        // Sha256 hash preimages
        if (!input.sha256_preimages.empty()) {
            UniValue sha256_preimages(UniValue::VOBJ);
            for (const auto& [hash, preimage] : input.sha256_preimages) {
                sha256_preimages.pushKVEnd(HexStr(hash), HexStr(preimage));
            }
            in.pushKV("sha256_preimages", std::move(sha256_preimages));
        }

        // Hash160 hash preimages
        if (!input.hash160_preimages.empty()) {
            UniValue hash160_preimages(UniValue::VOBJ);
            for (const auto& [hash, preimage] : input.hash160_preimages) {
                hash160_preimages.pushKVEnd(HexStr(hash), HexStr(preimage));
            }
            in.pushKV("hash160_preimages", std::move(hash160_preimages));
        }

        // Hash256 hash preimages
        if (!input.hash256_preimages.empty()) {
            UniValue hash256_preimages(UniValue::VOBJ);
            for (const auto& [hash, preimage] : input.hash256_preimages) {
                hash256_preimages.pushKVEnd(HexStr(hash), HexStr(preimage));
            }
            in.pushKV("hash256_preimages", std::move(hash256_preimages));
        }

        // PSBTv2
        if (psbtx.GetVersion() >= 2) {
            in.pushKV("previous_txid", input.prev_txid.GetHex());
            in.pushKV("previous_vout", static_cast<uint64_t>(input.prev_out));
            if (input.sequence.has_value()) {
                in.pushKV("sequence", static_cast<uint64_t>(*input.sequence));
            }
            if (input.time_locktime.has_value()) {
                in.pushKV("time_locktime", static_cast<uint64_t>(*input.time_locktime));
            }
            if (input.height_locktime.has_value()) {
                in.pushKV("height_locktime", static_cast<uint64_t>(*input.height_locktime));
            }
        }

        // Taproot key path signature
        if (!input.m_tap_key_sig.empty()) {
            in.pushKV("taproot_key_path_sig", HexStr(input.m_tap_key_sig));
        }

        // Taproot script path signatures
        if (!input.m_tap_script_sigs.empty()) {
            UniValue script_sigs(UniValue::VARR);
            for (const auto& [pubkey_leaf, sig] : input.m_tap_script_sigs) {
                const auto& [xonly, leaf_hash] = pubkey_leaf;
                UniValue sigobj(UniValue::VOBJ);
                sigobj.pushKV("pubkey", HexStr(xonly));
                sigobj.pushKV("leaf_hash", HexStr(leaf_hash));
                sigobj.pushKV("sig", HexStr(sig));
                script_sigs.push_back(std::move(sigobj));
            }
            in.pushKV("taproot_script_path_sigs", std::move(script_sigs));
        }

        // Taproot leaf scripts
        if (!input.m_tap_scripts.empty()) {
            UniValue tap_scripts(UniValue::VARR);
            for (const auto& [leaf, control_blocks] : input.m_tap_scripts) {
                const auto& [script, leaf_ver] = leaf;
                UniValue script_info(UniValue::VOBJ);
                script_info.pushKV("script", HexStr(script));
                script_info.pushKV("leaf_ver", leaf_ver);
                UniValue control_blocks_univ(UniValue::VARR);
                for (const auto& control_block : control_blocks) {
                    control_blocks_univ.push_back(HexStr(control_block));
                }
                script_info.pushKV("control_blocks", std::move(control_blocks_univ));
                tap_scripts.push_back(std::move(script_info));
            }
            in.pushKV("taproot_scripts", std::move(tap_scripts));
        }

        // Taproot bip32 keypaths
        if (!input.m_tap_bip32_paths.empty()) {
            UniValue keypaths(UniValue::VARR);
            for (const auto& [xonly, leaf_origin] : input.m_tap_bip32_paths) {
                const auto& [leaf_hashes, origin] = leaf_origin;
                UniValue path_obj(UniValue::VOBJ);
                path_obj.pushKV("pubkey", HexStr(xonly));
                path_obj.pushKV("master_fingerprint", strprintf("%08x", ReadBE32(origin.fingerprint.data())));
                path_obj.pushKV("path", WriteHDKeypath(origin.path));
                UniValue leaf_hashes_arr(UniValue::VARR);
                for (const auto& leaf_hash : leaf_hashes) {
                    leaf_hashes_arr.push_back(HexStr(leaf_hash));
                }
                path_obj.pushKV("leaf_hashes", std::move(leaf_hashes_arr));
                keypaths.push_back(std::move(path_obj));
            }
            in.pushKV("taproot_bip32_derivs", std::move(keypaths));
        }

        // Taproot internal key
        if (!input.m_tap_internal_key.IsNull()) {
            in.pushKV("taproot_internal_key", HexStr(input.m_tap_internal_key));
        }

        // Write taproot merkle root
        if (!input.m_tap_merkle_root.IsNull()) {
            in.pushKV("taproot_merkle_root", HexStr(input.m_tap_merkle_root));
        }

        // Write MuSig2 fields
        if (!input.m_musig2_participants.empty()) {
            UniValue musig_pubkeys(UniValue::VARR);
            for (const auto& [agg, parts] : input.m_musig2_participants) {
                UniValue musig_part(UniValue::VOBJ);
                musig_part.pushKV("aggregate_pubkey", HexStr(agg));
                UniValue part_pubkeys(UniValue::VARR);
                for (const auto& pub : parts) {
                    part_pubkeys.push_back(HexStr(pub));
                }
                musig_part.pushKV("participant_pubkeys", part_pubkeys);
                musig_pubkeys.push_back(musig_part);
            }
            in.pushKV("musig2_participant_pubkeys", musig_pubkeys);
        }
        if (!input.m_musig2_pubnonces.empty()) {
            UniValue musig_pubnonces(UniValue::VARR);
            for (const auto& [agg_lh, part_pubnonce] : input.m_musig2_pubnonces) {
                const auto& [agg, lh] = agg_lh;
                for (const auto& [part, pubnonce] : part_pubnonce) {
                    UniValue info(UniValue::VOBJ);
                    info.pushKV("participant_pubkey", HexStr(part));
                    info.pushKV("aggregate_pubkey", HexStr(agg));
                    if (!lh.IsNull()) info.pushKV("leaf_hash", HexStr(lh));
                    info.pushKV("pubnonce", HexStr(pubnonce));
                    musig_pubnonces.push_back(info);
                }
            }
            in.pushKV("musig2_pubnonces", musig_pubnonces);
        }
        if (!input.m_musig2_partial_sigs.empty()) {
            UniValue musig_partial_sigs(UniValue::VARR);
            for (const auto& [agg_lh, part_psig] : input.m_musig2_partial_sigs) {
                const auto& [agg, lh] = agg_lh;
                for (const auto& [part, psig] : part_psig) {
                    UniValue info(UniValue::VOBJ);
                    info.pushKV("participant_pubkey", HexStr(part));
                    info.pushKV("aggregate_pubkey", HexStr(agg));
                    if (!lh.IsNull()) info.pushKV("leaf_hash", HexStr(lh));
                    info.pushKV("partial_sig", HexStr(psig));
                    musig_partial_sigs.push_back(info);
                }
            }
            in.pushKV("musig2_partial_sigs", musig_partial_sigs);
        }

        // Proprietary
        if (!input.m_proprietary.empty()) {
            UniValue proprietary(UniValue::VARR);
            for (const auto& entry : input.m_proprietary) {
                UniValue this_prop(UniValue::VOBJ);
                this_prop.pushKV("identifier", HexStr(entry.identifier));
                this_prop.pushKV("subtype", entry.subtype);
                this_prop.pushKV("key", HexStr(entry.key));
                this_prop.pushKV("value", HexStr(entry.value));
                proprietary.push_back(std::move(this_prop));
            }
            in.pushKV("proprietary", std::move(proprietary));
        }

        // Unknown data
        if (input.unknown.size() > 0) {
            UniValue unknowns(UniValue::VOBJ);
            for (auto [key, value] : input.unknown) {
                unknowns.pushKVEnd(HexStr(key), HexStr(value));
            }
            in.pushKV("unknown", std::move(unknowns));
        }

        if (auto it = labels.inputs.find(i); it != labels.inputs.end()) {
            in.pushKV("key_labels", std::move(it->second));
        }
        inputs.push_back(std::move(in));
    }
    result.pushKV("inputs", std::move(inputs));

    // outputs
    CAmount output_value = 0;
    UniValue outputs(UniValue::VARR);
    for (unsigned int i = 0; i < psbtx.outputs.size(); ++i) {
        const PSBTOutput& output = psbtx.outputs[i];
        UniValue out(UniValue::VOBJ);
        // Redeem script and witness script
        if (!output.redeem_script.empty()) {
            UniValue r(UniValue::VOBJ);
            ScriptToUniv(output.redeem_script, /*out=*/r);
            out.pushKV("redeem_script", std::move(r));
        }
        if (!output.witness_script.empty()) {
            UniValue r(UniValue::VOBJ);
            ScriptToUniv(output.witness_script, /*out=*/r);
            out.pushKV("witness_script", std::move(r));
        }

        // keypaths
        if (!output.hd_keypaths.empty()) {
            UniValue keypaths(UniValue::VARR);
            for (auto entry : output.hd_keypaths) {
                UniValue keypath(UniValue::VOBJ);
                keypath.pushKV("pubkey", HexStr(entry.first));
                keypath.pushKV("master_fingerprint", strprintf("%08x", ReadBE32(entry.second.fingerprint.data())));
                keypath.pushKV("path", WriteHDKeypath(entry.second.path));
                keypaths.push_back(std::move(keypath));
            }
            out.pushKV("bip32_derivs", std::move(keypaths));
        }

        // PSBTv2 stuff
        if (psbtx.GetVersion() >= 2) {
            out.pushKV("amount", ValueFromAmount(output.amount));
            UniValue spk(UniValue::VOBJ);
            ScriptToUniv(output.script, spk, /*include_hex=*/true, /*include_address=*/true);
            out.pushKV("script", spk);
        }

        // Taproot internal key
        if (!output.m_tap_internal_key.IsNull()) {
            out.pushKV("taproot_internal_key", HexStr(output.m_tap_internal_key));
        }

        // Taproot tree
        if (!output.m_tap_tree.empty()) {
            UniValue tree(UniValue::VARR);
            for (const auto& [depth, leaf_ver, script] : output.m_tap_tree) {
                UniValue elem(UniValue::VOBJ);
                elem.pushKV("depth", depth);
                elem.pushKV("leaf_ver", leaf_ver);
                elem.pushKV("script", HexStr(script));
                tree.push_back(std::move(elem));
            }
            out.pushKV("taproot_tree", std::move(tree));
        }

        // Taproot bip32 keypaths
        if (!output.m_tap_bip32_paths.empty()) {
            UniValue keypaths(UniValue::VARR);
            for (const auto& [xonly, leaf_origin] : output.m_tap_bip32_paths) {
                const auto& [leaf_hashes, origin] = leaf_origin;
                UniValue path_obj(UniValue::VOBJ);
                path_obj.pushKV("pubkey", HexStr(xonly));
                path_obj.pushKV("master_fingerprint", strprintf("%08x", ReadBE32(origin.fingerprint.data())));
                path_obj.pushKV("path", WriteHDKeypath(origin.path));
                UniValue leaf_hashes_arr(UniValue::VARR);
                for (const auto& leaf_hash : leaf_hashes) {
                    leaf_hashes_arr.push_back(HexStr(leaf_hash));
                }
                path_obj.pushKV("leaf_hashes", std::move(leaf_hashes_arr));
                keypaths.push_back(std::move(path_obj));
            }
            out.pushKV("taproot_bip32_derivs", std::move(keypaths));
        }

        // Write MuSig2 fields
        if (!output.m_musig2_participants.empty()) {
            UniValue musig_pubkeys(UniValue::VARR);
            for (const auto& [agg, parts] : output.m_musig2_participants) {
                UniValue musig_part(UniValue::VOBJ);
                musig_part.pushKV("aggregate_pubkey", HexStr(agg));
                UniValue part_pubkeys(UniValue::VARR);
                for (const auto& pub : parts) {
                    part_pubkeys.push_back(HexStr(pub));
                }
                musig_part.pushKV("participant_pubkeys", part_pubkeys);
                musig_pubkeys.push_back(musig_part);
            }
            out.pushKV("musig2_participant_pubkeys", musig_pubkeys);
        }

        // Proprietary
        if (!output.m_proprietary.empty()) {
            UniValue proprietary(UniValue::VARR);
            for (const auto& entry : output.m_proprietary) {
                UniValue this_prop(UniValue::VOBJ);
                this_prop.pushKV("identifier", HexStr(entry.identifier));
                this_prop.pushKV("subtype", entry.subtype);
                this_prop.pushKV("key", HexStr(entry.key));
                this_prop.pushKV("value", HexStr(entry.value));
                proprietary.push_back(std::move(this_prop));
            }
            out.pushKV("proprietary", std::move(proprietary));
        }

        // Unknown data
        if (output.unknown.size() > 0) {
            UniValue unknowns(UniValue::VOBJ);
            for (auto [key, value] : output.unknown) {
                unknowns.pushKVEnd(HexStr(key), HexStr(value));
            }
            out.pushKV("unknown", std::move(unknowns));
        }

        if (auto it = labels.outputs.find(i); it != labels.outputs.end()) {
            out.pushKV("key_labels", std::move(it->second));
        }
        outputs.push_back(std::move(out));

        // Fee calculation
        if (MoneyRange(output.amount) && MoneyRange(output_value + output.amount)) {
            output_value += output.amount;
        } else {
            // Hack to just not show fee later
            have_all_utxos = false;
        }
    }
    result.pushKV("outputs", std::move(outputs));
    if (have_all_utxos) {
        result.pushKV("fee", ValueFromAmount(total_in - output_value));
    }

    return result;
}

RPCMethod decodepsbt()
{
    static const RPCResult result{DecodePSBTDoc()};
    return RPCMethod{
        "decodepsbt",
        "Return a JSON object representing the serialized, base64-encoded partially signed Bitcoin transaction.",
        {
            {"psbt", RPCArg::Type::STR, RPCArg::Optional::NO, "The PSBT base64 string"},
        },
        result,
        RPCExamples{HelpExampleCli("decodepsbt", "\"psbt\"")},
        [](const RPCMethod& self, const JSONRPCRequest& request) -> UniValue {
            return PSBTToUniv(ParsePSBT(request.params[0].get_str()));
        },
    };
}
