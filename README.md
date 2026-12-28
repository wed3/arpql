# arpql

An Ethernet/IPv4 ARP endpoint in one SQLite SELECT statement.

## run

Requires Linux x86-64, Python 3.10+, SQLite 3.38+, iproute2, sudo and access to
`/dev/net/tun`.

```sh
make live
```

In another terminal:

```sh
sudo arping -I arpql -c 5 192.0.2.2
```

The script creates an isolated TAP interface at 192.0.2.1/30. The virtual
ARP endpoint uses 192.0.2.2 and MAC 02:00:00:00:00:02. The host TAP interface
uses MAC 02:00:00:00:00:01.

On startup, arpql also initiates an ARP request for 192.0.2.1.
The adapter terminal supports:

```text
resolve 192.0.2.1
cache
quit
```

A successful active resolution produces a learned event, and repeating the
resolution before its cache entry expires produces a cache hit event.

## architecture

The query:

1. Parses Ethernet and IPv4 ARP headers.
2. Validates hardware and protocol types, lengths, addresses and opcodes.
3. Constructs ARP replies for requests addressed to the endpoint.
4. Constructs broadcast ARP requests for active resolution.
5. Learns peers from valid requests and solicited replies.
6. Tracks pending resolutions and expires cache entries.
7. Returns complete padded Ethernet frames without an FCS.

The cache and pending state are represented as JSON. The Python adapter
passes this state back to the next execution without participating in
protocol decisions.

## benchmark

```sh
make bench
```

The in-process benchmark measures repeated 60-byte ARP requests,
including state updates and frame decoding, on one thread. TAP overhead
is excluded. Local development tests are available through `make test`.

## benchmarks

AMD Ryzen 9 5950X, Arch Linux, SQLite 3.55.0.

| Metric | Result |
|---|---:|
| In-process throughput | 8,477 replies/sec |
| Processing latency | 118.0 µs |
| Live average response time | 0.833 ms |
| Live packet loss (5 probes) | 0% |

The in-process benchmark uses 60-byte Ethernet frames on a single thread.

Reproduce with `make bench`.

## license

Zero-Clause BSD (0BSD).
