// Copyright (c) 2026-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or https://opensource.org/license/mit.

#ifndef BITCOIN_RPC_PSBT_H
#define BITCOIN_RPC_PSBT_H

#include <string>

class PartiallySignedTransaction;
class RPCMethod;
struct RPCResult;
class UniValue;

RPCMethod decodepsbt();

RPCResult DecodePSBTDoc();
/** Decode a base64-encoded PSBT, throwing an RPC deserialization error on failure. */
PartiallySignedTransaction ParsePSBT(const std::string& base64);
UniValue PSBTToUniv(const PartiallySignedTransaction& psbt);

#endif // BITCOIN_RPC_PSBT_H
