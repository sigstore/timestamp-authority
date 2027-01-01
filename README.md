[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/sigstore/timestamp-authority/badge)](https://api.securityscorecards.dev/projects/github.com/sigstore/timestamp-authority)

# Sigstore Timestamp Authority

A service for issuing [RFC 3161 timestamps](https://datatracker.ietf.org/doc/html/rfc3161).

Timestamps conform to the [RFC 3628 policy](https://datatracker.ietf.org/doc/html/rfc3628).
The timestamp structure conforms to the updates in [RFC 5816](https://datatracker.ietf.org/doc/rfc5816).

If you use v2, see [what changes in v3](docs/v3-changes.md).

## Security model

[Trusted timestamping](https://en.wikipedia.org/wiki/Trusted_timestamping) is a process that has been around for some time.
It provides a timestamp record of when a document was created or modified.

A timestamp authority creates signed timestamps using public key infrastructure. The operator of the timestamp
authority must secure the signing key material to prevent unauthorized timestamp signing.

Timestamps use the clock of the machine that the server runs on. The server doesn't check this clock, so the operator
must keep it synchronized.

## Timestamping within Sigstore

Timestamps are a critical component of [Rekor](https://github.com/sigstore/rekor), Sigstore's signature transparency log.
Timestamps are used to verify short-lived certificates. Currently, the timestamp comes from Rekor's own internal clock,
which is not externally verifiable or immutable. Using signed timestamps issued from timestamp authorities mitigates the risk of
Rekor's clock being manipulated.

As a artifact signer, you can:

* Generate a signature over an artifact
* Fetch a timestamp for that signature (more below in [What to sign](#what-to-sign))
* Upload the signature, artifact hash, and certificate to Rekor (hashedrekord record type)
* Upload the timestamp to Rekor (rfc3161 record type)
  * This step is important because it makes the timestamps publicly auditable

As an artifact verifier:

* Fetch the artifact entry from Rekor
* If the artifact was signed with a certificate, verify its expiration
  * If you trust Rekor's clock, verify the certificate with the timestamp in the Rekor response
  * If you trust an external timestamp authority, fetch the timestamp from Rekor, verify the
     signed timestamp, and verify the certificate using the signed timestamp

### What to sign

For usage within Sigstore, we recommend signing over a value that is associated with a signature.
For [Cosign](https://github.com/sigstore/cosign/), we have chosen to sign the artifact signature,
a process called "countersigning". We sign over the raw signature bytes, not a base64-encoded value. Signing
over the signature ensures that the signature, not the artifact, was created at a certain time.

## Local development

Prerequisites: Go and `openssl`. On macOS, run `brew install openssl`, because some tests don't work with the LibreSSL
that comes with it.

To launch the server, run either:

* `docker compose up`
* The following commands:

    ```shell
    make timestamp-server
    ./test/create_test_chain.sh bin
    ./bin/timestamp-server --http-address=localhost:3004 \
        --file-signer-key-path=bin/key.pem --certificate-chain-path=bin/ts_chain.pem
    ```

Both create a new signing key and certificate chain. **They should not be used for production.**

To fetch a timestamp with `openssl` and `curl`:

1. Retrieve the verification chain: `curl http://localhost:3004/api/v1/timestamp/certchain > ts_chain.pem`
1. Split chain into root CA certificate and "untrusted" intermediate and leaf certificates:
   1. Split: `csplit -s -f tmpcert- ts_chain.pem '/-----BEGIN CERTIFICATE-----/' '{*}'`
      * Note, on macOS, you will need to install GNU utilities with `brew install coreutils`, and use `gcsplit`
   1. Remove empty file: `rm tmpcert-00`
   1. Get root: `mv $(ls tmpcert-* | tail -1) root.crt.pem`
   1. Merge remaining certificates: `cat tmpcert-* > chain.crts.pem`
   1. Remove temp files: `rm tmpcert-*`
1. Create test blob to sign: `echo "myblob" > myblob`
1. Create timestamp request: `openssl ts -query -data myblob -cert -sha256 -out request.tsq`
1. Fetch timestamp: `curl -sSH "Content-Type: application/timestamp-query" --data-binary @request.tsq http://localhost:3004/api/v1/timestamp -o response.tsr`
1. Verify timestamp: `openssl ts -verify -in response.tsr -data "myblob" -CAfile root.crt.pem -untrusted chain.crts.pem`
   * Note that you will see a warning that one certificate is "not a CA cert", but this is expected, as you need to provide the TSA signing certificate
     in case the certificate is not included in the response. When generating the timestamp query, setting `-cert` will mandate the signing certificate
     is included.
1. Inspect timestamp: `openssl ts -reply -in response.tsr -text`

### Tests

```shell
go test -race ./...
```

The end-to-end tests in `cmd/timestamp-server/e2e_test.go` build and run the server, and send it requests with Go,
`curl` and `openssl`. If one of these tools isn't installed, the tests that use it are skipped, or fail if `CI` is set.

Both request formats have a fuzz test:

```shell
go test -fuzz=FuzzParseDERRequest ./pkg/server
go test -fuzz=FuzzParseJSONRequest ./pkg/server
```

## API

| Request | Response |
| --- | --- |
| `POST /api/v1/timestamp` | A signed timestamp |
| `GET /api/v1/timestamp/certchain` | The certificate chain in PEM format, from the leaf to the root |
| `GET /ping` | `.`, for health checks |

`/api/v1/timestamp` accepts RFC 3161 requests with the content type `application/timestamp-query`, and JSON requests with
the content type `application/json`. For both, the timestamp is an RFC 3161 response (`application/timestamp-reply`).

If the server refuses an RFC 3161 request or can't sign it, it sends an RFC 3161 rejection. All other errors are JSON:

```json
{"code": 400, "message": "Weak hash algorithm in timestamp request"}
```

### Making a request with JSON

```shell
curl -sSH "Content-Type: application/json" -d @request.json http://localhost:3004/api/v1/timestamp -o response.tsr
```

For example, `request.json` could be:

```json
{
  "artifactHash": "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
  "certificates": true,
  "hashAlgorithm": "sha256",
  "nonce": 1123343434,
  "tsaPolicyOID": "1.3.6.1.4.1.57264.2"
}
```

| Field | Type | Contents |
| --- | --- | --- |
| `artifactHash` | string | Required. The artifact's hash, in base64 |
| `hashAlgorithm` | string | Required. `sha256`, `sha384` or `sha512` |
| `certificates` | boolean | Whether to include the signing certificate in the response. The default is `false`. |
| `nonce` | integer | A number that the server copies into the timestamp |
| `tsaPolicyOID` | string | The policy to issue the timestamp under. The server refuses the request if it doesn't accept this policy. |

The request can be up to 1024 bytes long.

## Production deployment

The server needs a signing key and its certificate chain:

```shell
timestamp-server --http-address=:3004 --file-signer-key-path=key.pem --certificate-chain-path=chain.pem
```

To serve TLS, pass `--https-address`, `--tls-certificate` and `--tls-key`. Add `--tls-ca` to require client certificates.
Prometheus metrics are on port 2112. To change that, use `--metrics-address`. `timestamp-server --help` lists all flags,
and `timestamp-server version` shows the version.

### Signing key

The key is an unencrypted PEM file with an ECDSA key for the curve P-384 or P-521, or an ML-DSA key. Anyone who can read
this file can issue timestamps, so restrict access to it.

The server doesn't support keys in a KMS. If you need one, write a program that passes a `crypto.Signer` to `pkg/server`:

```go
handler, err := server.New(server.Config{Signer: kmsSigner, CertChain: chain})
```

The handler only answers requests. Your program also has to open the ports, set up TLS and timeouts, serve
`handler.Metrics()`, and shut down cleanly. `cmd/timestamp-server/main.go` shows how.

### Certificate chain

The chain file contains the certificates in PEM format: first the leaf, then any intermediates, then the root. The server
doesn't start if the chain isn't valid:

* The leaf certificate must be for the signing key. Its only extended key usage must be timestamping, and that extension
  must be critical.
* Intermediate certificates must have the timestamping extended key usage. It doesn't have to be critical, and they can
  have others.
* Each certificate must be signed by the next one in the file.
* Every certificate in the file must be valid now. If one expires later, the server refuses all requests for timestamps.

To get a leaf certificate from an existing certificate authority, create a certificate signing request with the key, and
have the authority sign it.

## Security

Should you discover any security issues, please refer to Sigstore's [security
process](https://github.com/sigstore/.github/blob/main/SECURITY.md).
