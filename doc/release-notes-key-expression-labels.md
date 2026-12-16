Wallet RPCs
-----------

- `setkeylabel descriptor key_expression label` assigns a wallet label to one
  key expression in a descriptor. Use the public descriptor from
  `listdescriptors` and the complete expression as it appears in that descriptor.
  The expression must occur exactly once. Set an empty label to remove it.
  Earlier versions of Bitcoin Core can still open the wallet but ignore these
  labels. Text dumps created with `bitcoin-wallet dump` omit key expression
  labels. Use `backupwallet` to preserve them.

- `walletdecodepsbt psbt` adds a `key_labels` array to decoded PSBT inputs and
  outputs whose scripts match labeled expressions in the wallet. Each entry
  includes the descriptor, key expression, derived public key, and label.
  If several wallet descriptors produce the same script, each keeps its own
  labels. Input labels require a previous output supplied by the PSBT or known
  to the wallet.
