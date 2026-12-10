Wallet RPCs
-----------

- `setkeylabel descriptor key_expression label` assigns a wallet label to one
  key expression in a descriptor. Use the public descriptor from
  `listdescriptors` and the complete expression as it appears in that descriptor.
  The expression must occur exactly once. Set an empty label to remove it.
