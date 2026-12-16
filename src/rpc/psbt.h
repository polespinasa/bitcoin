// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit.

#ifndef BITCOIN_RPC_PSBT_H
#define BITCOIN_RPC_PSBT_H

#include <rpc/util.h>
#include <univalue.h>

#include <cstddef>
#include <map>
#include <string>
#include <vector>

class PartiallySignedTransaction;

RPCMethod decodepsbt();

/** Wallet labels to display on the specified PSBT inputs and outputs. */
struct PSBTKeyLabels {
    std::map<size_t, UniValue> inputs;
    std::map<size_t, UniValue> outputs;
};

RPCResult DecodePSBTDoc(const std::vector<RPCResult>& extra_fields = {});
/** Decode a base64-encoded PSBT, throwing an RPC deserialization error on failure. */
PartiallySignedTransaction ParsePSBT(const std::string& base64);
UniValue PSBTToUniv(const PartiallySignedTransaction& psbt, PSBTKeyLabels labels = {});

#endif // BITCOIN_RPC_PSBT_H
