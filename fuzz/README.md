# Fuzzing

Use a nightly Rust toolchain and the version of
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) in `mise.lock`.
The reader target embeds three test databases from the Git submodule.
From the repository root, run these commands.

```sh
git submodule update --init
mise install --locked rust cargo:cargo-fuzz
mise exec cargo:cargo-fuzz -- cargo +nightly fuzz list
```

Choose a target and run it for 30 seconds. Omit `-- -max_total_time=30`
to run until you stop it or it finds a crash.

```sh
mise exec cargo:cargo-fuzz -- cargo +nightly fuzz run decode -- -max_total_time=30
mise exec cargo:cargo-fuzz -- cargo +nightly fuzz run reader -- -max_total_time=30
```

Both targets decode values with a generic Serde visitor and as a map
with `String` keys, a struct, and an enum. The enum accepts unit variants,
newtype variants, and unknown names through `#[serde(other)]`.

- `decode` treats the input as one value in the data section. It also
  verifies that value.
- `reader` tries the input as a database and as edits to the IPv4,
  mixed IPv4/IPv6, and decoder test databases. It verifies each database,
  compares lookups with and without the prefix index, and visits up to
  256 networks. It decodes the first 64 distinct record offsets per
  database with each target type. The decoder database includes nested
  maps and arrays for path lookups.

If a target crashes, cargo-fuzz saves the input under `fuzz/artifacts/`.
Minimize it with the same target.

```sh
mise exec cargo:cargo-fuzz -- cargo +nightly fuzz tmin <target> fuzz/artifacts/<target>/<crash-file>
```

Add the minimized input or a smaller equivalent case to the test suite.
