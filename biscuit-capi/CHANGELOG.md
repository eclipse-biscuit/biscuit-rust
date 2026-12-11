# `7.0.1`

- Fix `biscuit_sealed_size` and `biscuit_serialize_sealed`: `biscuit_sealed_size` returned the
  size of the unsealed token, and `biscuit_serialize_sealed` aborted the process on every call (#393)

# `7.0.0`

- Use `biscuit-auth` `7.0.0`
- Support for ECDSA secp384r1 (P-384) keys, with `SignatureAlgorithm::Secp384r1` (Saoirse Aronson) (#387)
- `key_pair_algorithm` and `public_key_algorithm` return the algorithm of a key (Saoirse Aronson) (#387)
- New error kinds: `FormatTokenLimit` and `FormatBlockLimit` for deserialization limits,
  `TooManySteps` for the step counter
- `biscuit_from` and the build functions record an error when they return `NULL`
- Fix `string_free`, which did not free non-null strings
- `biscuit-capi` compiles for `wasm32-wasip1`

## Breaking changes

- The `KeyPair` type is renamed to `PrivateKey`. The `key_pair_*` functions keep their names and
  now take and return `PrivateKey` values.
- `FormatSignatureDeserializationError` is renamed to `UnusedFormatSignatureDeserializationError`:
  it was never returned. It is kept to avoid changing the enum int values.
