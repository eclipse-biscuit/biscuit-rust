# `0.3.0`

- Fix parsing of empty maps in facts (#355)

## Breaking changes

- Bump nom version in exported types
- Update macro codegen to follow biscuit-auth 7.0.0 changes 
- The `serde-error` feature is renamed to `serde-types`
- `LanguageError`’s JSON encoding is now `snake_case`d and adjacently-tagged (`type` / `value` fields)
- Support for `secp384r1/` public keys, with `builder::Algorithm::Secp384r1` (Saoirse Aronson) (#387)

# `0.2.0`

- [biscuit-datalog 3.3](https://www.biscuitsec.org/blog/biscuit-3-3/) support (#217 and #271)

# `0.1.1`

- Support chained method calls

# `0.1.0` 

- Initial release
