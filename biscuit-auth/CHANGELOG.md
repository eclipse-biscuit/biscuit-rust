# `7.1.0`

- `ThirdPartyBlock` can be deserialized with `deserialize` and `deserialize_base64`
- `ThirdPartyRequest::deserialize` rejects requests with an empty previous signature
- Appending a block (first-party or third-party) to a sealed token returns `error::Token::AppendOnSealed` instead of `error::Token::AlreadySealed`

# `7.0.0`

- Abstract biscuits over the crypto implementation (#334) Tokens are generic over the key type used
  to sign them and four new traits are added: `Sign` and `SerializePrivateKey` for private keys and
  `Verify` and `SerializePublicKey` for public keys.
- New `PublicKeyData` type representing the inert data representation of a public key as it is
  stored in a token, as well as `PublicKeys`, the block's public key table.  (#334)
- `Term` implements `From<Uuid>` with the `uuid` feature.
- Scope parameters are `Into<PublicKeyData>` so they can take anything which can be converted into a
  public key (including `&K: SerializePublicKey`).
- `BlockBuilder` can be serialized to and deserialized from the binary representation of the
  protobuf `Block` message with `to_vec` and `from_bytes`.
- `biscuit-auth` and `biscuit-capi` compile for `wasm32-wasip1`: the `Instant` shim based on
  `performance.now()` is now limited to `wasm32-unknown-unknown`, other wasm targets use
  `std::time::Instant`.
- `Authorizer` now carries a step counter that aborts datalog evaluation after a given number of operations. This is more reliable and finer-grained than the timer approach (#352, #357)
- `DeserializationLimits` allows rejecting tokens at deserialization time based on various criteria (size, block count, signature algorithms, datalog features) (#360)
- `Display` for `Biscuit` prints third-party blocks with their own symbol table instead of the token's (Tymofii Pidlisnyi)
- Fix `reject if` checks with multiple queries (`reject if a or b`) in the authorizer (#373)
- For ECDSA (secp256r1) signatures, `revocation_identifiers()` also lists the alternate (low-s / high-s) form of each block signature, after the per-block identifiers (#374)
- `UnverifiedBiscuit::from_with_symbols` and related constructors are generic over the key type, like their `Biscuit` counterparts (Saoirse Aronson) (#383)
- `RootKeyProvider` no longer needs to provide the same key type as the token's block keys (Saoirse Aronson) (#384)
- Support for ECDSA secp384r1 (P-384) signatures, with `Algorithm::Secp384r1` (Saoirse Aronson) (#387)

## Breaking changes

- `KeyPair` is removed; use `PrivateKey` directly instead of `KeyPair`. APIs that previously took a
  keypair are replaced with APIs that take a `PrivateKey` (i.e. `append_with_keypair` ->
  `append_with_key`, `append_third_party_with_keypair` -> `append_third_party_with_key`).
- `Biscuit` and `UnverifiedBiscuit` are generic over the private key type contained in their
  proof. These are defaulted to `PrivateKey`, so this change should be transparent for most users
  who use the default crypto types.
- `RootKeyProvider` has an associated `Key` type, which is the type of the root key that is
  provided.
- All `algorithm()` methods return `builder::Algorithm` instead of
  `format::schema::public_key::Algorithm`.
- Datalog scopes now take `PublicKeyData` instead of the cryptographic `PublicKey` type.
- The `ToAnyParam` trait and `AnyParam` enum are removed; users who were implementing `ToAnyParam`
  for custom types should implement `From<MyType> for Term` instead.
- The `set_macro_param` and `set_macro_scope_param` methods are removed; macros now call
  `set_lenient` and `set_scope_lenient`.
- `TrustedOrigin`'s `Default` implementation changed to match its previous inherent `default`
  function (#327)
- `format::schema` types are not re-exported anymore
- `BiscuitWebKey::expires_at` is now an `Option<time::OffsetDateTime>` instead of an
  `Option<chrono::DateTime<FixedOffset>>`; the `bwk` feature no longer depends on `chrono`. The
  serialized format (RFC 3339) is unchanged.
- The `serde-error` feature is renamed to `serde-types`. In
  addition to errors, it derives `Serialize` and `Deserialize` for `DeserializationLimits`,
  `BlockLimits` and the enums they use. When deserializing limits, missing fields default to
  `allow_everything()` and unknown fields are rejected.
- Error types’ JSON encoding is now `snake_case`d, enums with data are adjacently-tagged (`type` / `value` fields), and enums without data (`TokenLimit`, `BlockLimit`) are plain strings. This affects the samples file (where results are now `{"type": "ok" | "err", "value": …}`), and dependencies relying on the `serde-types` (formerly `serde-error`) feature.
- `error::Format::SignatureDeserializationError` is removed: it was never returned (#303). It is kept in the C API to avoid changing the enum int values.

# `6.0.0`

- support for `pem` / `der` private and public keys (#212 and #265)
- [biscuit-datalog 3.3](https://www.biscuitsec.org/blog/biscuit-3-3/) support (#217 and #271)
- Support for P256 signatures (#108)
- `query_exactly_once()` (#260) (Baran Yildirim)

## Breaking changes

- Syntax updates related to [biscuit-datalog 3.3](https://www.biscuitsec.org/blog/biscuit-3-3/) support (#217) (sets are now denoted with `{}`, `==` is now lenient equals).
- Separate `AuthorizerBuilder` from `Authorizer` (#250, #255, #274)
- include algorithm prefix in public/private key strings (#261, #276)
- `UnverifiedBiscuit.external_public_keys()` now returns `PublicKey`s, not byte vecs (#263)

# `5.0.0`

- fix [GHSA-rgqv-mwc3-c78m](https://github.com/biscuit-auth/biscuit/security/advisories/GHSA-rgqv-mwc3-c78m)

# `4.1.1`

- remove PKCS8 file loading functions (#208)

# `4.1.0` (yanked)

**This release was yanked because PKCS8 file loading functions, activated by the `pem` feature, could not compile. Those functions are removed in #208. PKCS8 parsing from buffers is still available**

- fix: typo in documentation (#190) (Rémi Duraffort)
- fix: include all authorizer facts and rules when using `Display` (#195) (Clément Delafargue)
- Add optional support for PEM/DER parsing (#204) (Baran Yildirim)

# `4.0.0`

- macros for individual statements: `fact!`, `check!`, `policy!` (#175, #176) (Clément Delafargue)
- fix: parse empty strings (#177) (Clément Delafargue)
- breaking: update ed25519-dalek to 2.0, rand_core to 0.6 and rand to 0.8 (#136) (Geoffroy Couprie)
- Optional support for Biscuit Web Key representation (#173) (Clément Delafargue)
- expose authorizer runtime values (#174) (Clément Delafargue)

# `3.2.0`

- Support for chained method calls (#153) (Geoffroy Couprie)
- Prevent facts from carrying variables (#154) (Clément Delafargue)
- Make the authorizer text representation stable (#155) (Clément Delafargue)
- Improve samples (#156, #158, #160, #161) (Clément Delafargue, Geoffroy Couprie)
- Fix rule symbol translation in snapshots (#159) (Geoffroy Couprie)
- Make the TTL check helper more compact (#162) (Clément Delafargue)
- Root key provider improvements (#164, #168) (Tristan Germain)
- Allow reading a token root key id (#167) (Clément Delafargue)

# `3.1.0`

- Add missing support for equality on booleans (#149) (Geoffroy Couprie)
- `ThirdPartyBlock` can be cloned (#145) (Clément Delafargue)

# `3.0.0`

- Fix rendering of set terms (#140) (Clément Delafargue)
- handle expression execution failure (#135) (Geoffroy Couprie)
- support for authorizer snapshots (#127, #133, #137) (Geoffroy Couprie, Clément Delafargue)
- Add support for != in datalog (#128) (Clément Delafargue)
- Improved `Authorizer::print_world()` (#126, #129) (Geoffroy Couprie)

# `3.0.0-alpha4`

- Support for bitwise operators on ints (#122) (Nathan Walsh)
- Fix operators precedence (#121) (Clément Delafargue)
- Fix public key display in `UnverifiedBiscuit` (#119) (Clément Delafargue)
- Add `Display` implementation for `Biscuit` (Bastien Vigneron)

# `3.0.0-alpha3`

- Support for `check all` (#107) (Geoffroy Couprie)
- Add `Debug` implementation for third-party requests (#116) (Pierre Tondereau)
- Add the current block to the default rule scope (#115) (Clément Delafargue, Geffroy Couprie)
- Macro overhaul (#109) (Till Höppner)
- Support for using UUIDs as terms (#110) (Till Höppner)
- Make the `Convert` trait public (#106) (Akanoa)

# `3.0.0-alpha2`

- Fix clippy warnings (#82) (Matthias Vogelgesang)
- Remove panics from parser (#102) (Pierre Tondereau)
- Use rule scopes in authorizer query (#100) (Clément Delafargue)
- API updates (#98, #99) (Geoffroy Couprie, Clément Delafargue)
- 3rd party requests API updates (#96) (Geoffroy Couprie)

# `3.0.0-alpha1`

- Third-party blocks (#79, #92, #93, #94) (Geoffroy Couprie, Clément Delafargue)
- API cleanup (#86, #88, #89) (Geoffroy Couprie, Clément Delafargue)
- Improved macro errors (#77) (Clément Delafargue)


# `2.2.0`

- Datalog macros (#76) (Clément Delafargue)
- Add `Authorizer::dump_code` (Clément Delafargue)
- Parameter interpolation (#69, #71) (Clément Delafargue)
- Fix deprecation warnings (#73) (Pierre Tondereau)
- Remove symbols leftovers (#68) (Clément Delafargue)
- Biscuit sealing improvements (#64, #65) (Clément Delafargue)
