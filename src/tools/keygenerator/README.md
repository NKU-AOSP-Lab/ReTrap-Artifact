# KeyGenerator (`src/tools/keygenerator`)

`keygenerator` is a multi-threaded Go utility for offline generation of
`DNSKEY` pairs that collide on the same RFC 4034 `KeyTag` (Section V-A of the
paper, *Payload Fabrication*).

By default, the testbed's experimental authoritative server (`autotraps`) loads
the 51 pre-generated colliding `ECDSAP384SHA384` keys in `src/autotraps/keys/`
(all sharing `KeyTag` `29571`, matching `src/trust-anchor/test.key`). Use this
utility if you want to generate fresh colliding keys offline or benchmark
multi-core key-generation throughput.

## Usage

Run all commands from the `src/` directory with Go 1.24 or later (no external
network dependencies are required):

```bash
cd src

# Generate 5 colliding ECDSA P-384 KSK pairs matching the testbed's KeyTag (29571)
# and save them in the directory layout loaded by `autotraps`.
go run ./tools/keygenerator -tag 29571 -count 5 -out /tmp/colliding-keys

# Generate a new colliding set using a fresh KeyTag (chosen from the first key).
go run ./tools/keygenerator -count 5 -out /tmp/fresh-keys

# Benchmark offline key-generation throughput for 10 seconds across 8 workers
# without writing key files to disk.
go run ./tools/keygenerator -duration 10s -workers 8
```

## Options

| Flag | Default | Description |
|---|---|---|
| `-tag` | `-1` | Target 16-bit `KeyTag` (`0`–`65535`). `-1` uses the `KeyTag` of the first generated key. |
| `-count` | `10` | Number of colliding key pairs to generate. |
| `-duration` | `0` | Optional time limit (e.g., `10s`) for throughput benchmarking. When set without overriding `-count`, runs until the timer expires. |
| `-workers` | CPU count | Number of parallel worker goroutines. |
| `-algorithm` | `ecdsap384` | DNSSEC algorithm: `ecdsap384` (14, paper default), `ecdsap256` (13), or `ed25519` (15). |
| `-flags` | `257` | DNSKEY flags: `257` (KSK/SEP) or `256` (ZSK). |
| `-out` | empty | Output directory. When set, saves each pair to `<out>/key_<nnnnnn>/{private_key,public_key}`. |

## Output Format and Trust Anchor Note

Each generated key pair is stored in its own subdirectory containing raw
`private_key` and `public_key` files, matching the layout expected by
`autotraps --key-directory <dir>`.

> **Note:** Do not overwrite `src/autotraps/keys/` unless you also update the
> corresponding trust anchors (`src/trust-anchor/test.key` and resolver
> configurations), as the default testbed resolvers validate the `test` zone
> against the primary key in `src/autotraps/keys/`.
