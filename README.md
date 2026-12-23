# kms-pgp-sign

`kms-pgp-sign` writes OpenPGP detached signatures (`.asc` files) with an RSA
signing subkey whose private key is held in AWS KMS. The signatures are
ordinary OpenPGP signatures: `gpg --verify` checks them against the published
public key, and nobody needs the private key on their machine.

GnuPG cannot talk to KMS. This tool builds the OpenPGP signature itself and
asks KMS only to sign the SHA-512 digest.

## How it works

1. It reads the published public key (for example `security.asc`) and finds
   the signing subkey by its key ID. The key ID depends on the subkey's
   creation time, so the tool takes the whole subkey packet from there.
2. It fetches the KMS public key and refuses to sign unless it is the same RSA
   key.
3. For each file, it hashes the file and the OpenPGP signature trailer with
   SHA-512, calls KMS `Sign` with `MessageType=DIGEST` and
   `RSASSA_PKCS1_V1_5_SHA_512`, and writes `<file>.asc`.

It never overwrites an existing `.asc` file.

## Usage

```bash
kms-pgp-sign -key alias/release-signing -public-key security.asc \
  -subkey 6A01FBA57CDE6C31 release-1.0.tar.gz release-1.0.zip
```

| Flag | Meaning |
| --- | --- |
| `-key` | KMS key ID, ARN or alias |
| `-public-key` | Armored OpenPGP public key that contains the subkey |
| `-subkey` | The subkey's 16-hex-digit key ID |

AWS credentials and region come from the usual SDK sources: environment
variables, `AWS_PROFILE`, or the role from
[`aws-actions/configure-aws-credentials`](https://github.com/aws-actions/configure-aws-credentials)
in GitHub Actions.

Verify the result as with any other signature:

```bash
gpg --import security.asc
gpg --verify release-1.0.tar.gz.asc release-1.0.tar.gz
```

## Requirements

- A sign-only RSA subkey of your OpenPGP key, with its public key published.
- A KMS key with key spec `RSA_4096` (or another RSA size), usage
  `SIGN_VERIFY` and origin `EXTERNAL`, holding that subkey's private key as
  imported key material. AWS documents the import in
  [Importing key material for AWS KMS keys](https://docs.aws.amazon.com/kms/latest/developerguide/importing-keys.html).
- IAM permissions `kms:Sign` and `kms:GetPublicKey` on that key.

Only RSA keys and version 4 signatures are supported.

## Build and test

```bash
go build .
go test ./...
```

The tests sign with a local RSA key behind the same `crypto.Signer` interface
that the KMS signer implements, so they need no AWS access.

## License

Apache License 2.0. See [LICENSE](LICENSE).
