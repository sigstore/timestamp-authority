# Changes in v3

v3 is a smaller server with fewer features. It only depends on `digitorus/timestamp`,
`digitorus/pkcs7` and the Go standard library. Clients can keep sending the same
requests as with v2.

## Removed

- RSA, Ed25519, P-224 and P-256 keys for signing timestamps. See [Signing](#signing).
- KMS, Tink and in-memory signers, and encrypted key files. The server only reads
  the signing key from an unencrypted file. Go programs can use `pkg/server` with
  any other `crypto.Signer`.
- NTP monitoring. The operator must keep the machine's clock synchronized. The
  requirement to detect clock drift is no longer in the
  [timestamp policy](tsa-policy.md) (section 7.3.2).
- `timestamp-cli` and its container image. Use `openssl ts` and `curl` instead, as
  shown in the [README](../README.md#local-development).
- `fetch-tsa-certs`, the Go client package and the generated code.
- `openapi.yaml`, and the `/swagger.json` and `/docs` endpoints. The
  [README](../README.md#api) describes the API.
- The banner, tree state and compiler in the output of `timestamp-server version`, and
  its `--json` flag.
- The Certificate Maker templates, and the guides for Certificate Maker and AWS KMS.
- The config file and environment variables.
- The option to accept intermediate certificates without the timestamping extended
  key usage.
- pprof, request IDs and Google Cloud trace IDs.
- Logs of successful requests, and logs as text. Logs are always JSON, as in v2 with
  `--log-type=prod`, but use `level` and `msg` where v2 has `severity` and `message`.

## Flags

| v2 | v3 |
| --- | --- |
| `timestamp-server serve` | `timestamp-server` |
| `--host`, `--port` | `--http-address=host:port` |
| `--scheme`, `--tls-host`, `--tls-port` | `--https-address=host:port` |
| `--timestamp-signer=file` | Not needed |
| `--experimental-enable-pqc` | Not needed for ML-DSA keys |
| Metrics always on port 2112 | `--metrics-address=host:port`, with port 2112 as the default |

These flags have the same names and meanings as in v2: `--file-signer-key-path`, `--certificate-chain-path`,
`--timestamp-signer-hash`, `--include-chain-in-response`, `--default-policy-oid`,
`--accepted-policy-oids`, `--allow-custom-extensions`, `--use-http-201`,
`--http-ping-only`, `--tls-certificate`, `--tls-key` and `--tls-ca`.

All other flags are gone. Timeouts and the 1 MB limit for request bodies are fixed at
v2's defaults. The request line and headers can have about 16 KB, where v2 allows
1 MB by default. There is no Unix socket or connection limit.

## Refused requests

If the server refuses an `application/timestamp-query` request, it sends an
RFC 3161 rejection with a failure code and a message. v2 sends JSON, labelled as
`application/timestamp-reply`. The HTTP status codes are the same as in v2.

| Problem | Failure code | HTTP status |
| --- | --- | --- |
| The policy isn't accepted | `unacceptedPolicy` | 400 |
| The request has an extension the server doesn't accept | `unacceptedExtension` | 400 |
| The hash algorithm is weak or unknown | `badAlg` | 400 |
| The version isn't 1 | `badRequest` | 400 |
| The request can't be parsed, or the digest has the wrong length | `badDataFormat` | 400 |
| Signing fails, or a certificate has expired | `systemFailure` | 500 |

- JSON requests still get JSON errors, now labelled `application/json`.
- Errors that aren't about the timestamp request itself are also JSON, such as an
  empty body, an unknown path or an unsupported content type.
- v2 accepts requests with any version. This server only accepts version 1.
- For MD5, SHA-3 and unknown hash algorithms, the message says that the hash is
  the problem. v2 only says "Error generating timestamp response".
- If the policy OID in a JSON request isn't valid, the message is "Invalid policy
  OID in timestamp request". v2 says that OIDs can have at most 128 components,
  even if that isn't the problem.
- The content types `*/*` and `application/*` get a 415, like any other type that
  the server doesn't support. v2 sends a 500.
- `timestamp-cli` and the Go client from v2 expect JSON errors. They still fail
  when a request is refused, but show a parsing error instead of the reason.

## Other changes to the API

- The `Accept` header is ignored. In v2, some values get an empty 500 or a 406.
- The 415 error always lists the allowed content types in the same order. In v2,
  the order can change when the server restarts.
- The CORS headers have fixed values. v2 only sends them if the request has an
  `Origin` header, and copies values from the request into them. Browsers allow
  and block the same requests as with v2.
- If a request for the certificate chain has a body, the server ignores it. v2
  refuses the request unless the body's content type is `application/json`.
- If a handler panics, the server closes the connection. v2 sends an empty 500.
- If the client has already disconnected when signing fails, the log and metrics
  show status 500. v2 shows 499.

## Signing

The timestamping key must be ECDSA with P-384 or P-521, or ML-DSA. The server
doesn't start with an RSA or Ed25519 key, or with an ECDSA key for P-224 or P-256.
If you use one of those with v2, you need a new key and certificate for v3.

This is only about the key that signs timestamps. CA and TLS certificates can still
use the other types, and `pkg/verification` still accepts timestamps that a v2
server signed with them.

- The server doesn't start with a policy OID that isn't valid, such as `5.1`, or
  that Go clients can't read, such as `1.2.2147483648`. v2 starts with either.
- The server doesn't start if any certificate in the chain is expired or not valid
  yet. v2 starts if it doesn't need that certificate to get from the leaf to the
  root, but then every timestamp request fails.
- The server doesn't start if a certificate in the chain file isn't signed by the
  next one. v2 starts with certificates that are in the wrong order or don't belong
  to the chain, but with `--include-chain-in-response`, every timestamp request
  then fails.
- ML-DSA keys work without an experimental flag.
- Files from `openssl ecparam -genkey` work as they are. v2 stops at the
  `EC PARAMETERS` block at the top.

## Shutdown

As in v2, the server finishes open requests when it gets SIGTERM or SIGINT, for up
to 15 seconds. A second signal now stops it right away. v2 ignores the second one.

## TLS

The server requires at least TLS 1.2 and accepts the same cipher suites as v2. For
key exchange, v2 only allows P-256. This server uses Go's defaults, which also
include P-384, P-521, X25519 and post-quantum key exchange.

The server doesn't start if a TLS flag is set without `--https-address`. v2
ignores its TLS flags if the `https` scheme isn't turned on.

## Metrics

The metric names, labels and buckets are the same as in v2, except that these are
missing:

- the three NTP metrics
- the Go runtime and process metrics that `client_golang` adds
- the two `promhttp_metric_handler` metrics, about requests for the metrics

`timestamp_authority_api_latency` has the same bug as in v2. Its buckets are in
seconds but its values are in nanoseconds, so every request ends up in the
`+Inf` bucket. `timestamp_authority_latency_by_api` doesn't have this problem.

## Go packages

The module path is now `github.com/sigstore/timestamp-authority/v3`.

- `pkg/verification` and `pkg/x509` have the same functions and types as in v2.
- `pkg/server` now has the HTTP API as an `http.Handler`. Its functions from v2 are
  gone.
- `pkg/api`, `pkg/client`, `pkg/generated`, `pkg/log`, `pkg/ntpmonitor`, `pkg/signer`
  and `pkg/x509/testutils` are gone.
