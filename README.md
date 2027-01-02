# ts-mls: A TypeScript MLS (Messaging Layer Security - RFC 9420) implementation

[![CI](https://github.com/LukaJCB/ts-mls/actions/workflows/ci.yml/badge.svg)](https://github.com/LukaJCB/ts-mls/actions/workflows/ci.yml) [![npm version](https://badge.fury.io/js/ts-mls.svg)](https://badge.fury.io/js/ts-mls) [![Coverage Status](https://coveralls.io/repos/github/LukaJCB/ts-mls/badge.svg?branch=main)](https://coveralls.io/github/LukaJCB/ts-mls?branch=main)

Typescript implementation of Messaging Layer Security (RFC 9420, MLS).

This project aims to be a full implementation of [RFC 9420](https://datatracker.ietf.org/doc/html/rfc9420) and focuses on immutability and type safety. It is suitable for browsers, Node.js, or serverless environments and supports the recently standardized Post Quantum public-key algorithms (FIPS-203, FIPS-204) as well as the X-Wing hybrid KEM combining X25519 and ML-KEM.

## Installation

> **Node.js Requirement**: Node.js 20+ is required when using this library in Node.js environments.

```bash
# npm
npm install ts-mls

# yarn
yarn add ts-mls

# pnpm
pnpm add ts-mls
```

This project currently only has a single dependency, `@hpke/core`. However, to support different Ciphersuites, you may need to install other libraries. As an example, to use the `MLS_128_DHKEMP256_AES128GCM_SHA256_P256` Ciphersuite, you would also have to install `@noble/curves`:

```bash
# npm
npm install @noble/curves

# yarn
yarn add @noble/curves

# pnpm
pnpm add @noble/curves
```

Please refer to the subsequent table to understand which additional dependencies are required to install for each Ciphersuite.

## Supported Ciphersuites

The following cipher suites are supported:

| KEM                      | AEAD             | KDF         | Hash    | Signature | Name                                                | ID     | Dependencies                                                                        |
| ------------------------ | ---------------- | ----------- | ------- | --------- | --------------------------------------------------- | ------ | ----------------------------------------------------------------------------------- |
| DHKEM-X25519-HKDF-SHA256 | AES128GCM        | HKDF-SHA256 | SHA-256 | Ed25519   | MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519        | 1      |                                                                                     |
| DHKEM-P256-HKDF-SHA256   | AES128GCM        | HKDF-SHA256 | SHA-256 | P256      | MLS_128_DHKEMP256_AES128GCM_SHA256_P256             | 2      | @noble/curves                                                                       |
| DHKEM-X25519-HKDF-SHA256 | CHACHA20POLY1305 | HKDF-SHA256 | SHA-256 | Ed25519   | MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519 | 3      | @hpke/chacha20poly1305                                                              |
| DHKEM-X448-HKDF-SHA512   | AES256GCM        | HKDF-SHA512 | SHA-512 | Ed448     | MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448            | 4      | @noble/curves, @hpke/dhkem-x448                                                     |
| DHKEM-P521-HKDF-SHA512   | AES256GCM        | HKDF-SHA512 | SHA-512 | P521      | MLS_256_DHKEMP521_AES256GCM_SHA512_P521             | 5      | @noble/curves                                                                       |
| DHKEM-X448-HKDF-SHA512   | CHACHA20POLY1305 | HKDF-SHA512 | SHA-512 | Ed448     | MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_Ed448     | 6      | @hpke/chacha20poly1305, @noble/curves, @hpke/dhkem-x448                             |
| DHKEM-P384-HKDF-SHA384   | AES256GCM        | HKDF-SHA384 | SHA-384 | P384      | MLS_256_DHKEMP384_AES256GCM_SHA384_P384             | 7      | @noble/curves                                                                       |
| ML-KEM-512               | AES128GCM        | HKDF-SHA256 | SHA-256 | Ed25519   | MLS_128_MLKEM512_AES128GCM_SHA256_Ed25519           | 0xf007 | @hpke/ml-kem                                                                        |
| ML-KEM-512               | CHACHA20POLY1305 | HKDF-SHA256 | SHA-256 | Ed25519   | MLS_128_MLKEM512_CHACHA20POLY1305_SHA256_Ed25519    | 0xf008 | @hpke/ml-kem, @hpke/chacha20poly1305                                                |
| ML-KEM-768               | AES256GCM        | HKDF-SHA384 | SHA-384 | Ed25519   | MLS_256_MLKEM768_AES256GCM_SHA384_Ed25519           | 0xf009 | @hpke/ml-kem                                                                        |
| ML-KEM-768               | CHACHA20POLY1305 | HKDF-SHA384 | SHA-384 | Ed25519   | MLS_256_MLKEM768_CHACHA20POLY1305_SHA384_Ed25519    | 0xf00a | @hpke/ml-kem, @hpke/chacha20poly1305                                                |
| ML-KEM-1024              | AES256GCM        | HKDF-SHA512 | SHA-512 | Ed25519   | MLS_256_MLKEM1024_AES256GCM_SHA512_Ed25519          | 0xf00b | @hpke/ml-kem                                                                        |
| ML-KEM-1024              | CHACHA20POLY1305 | HKDF-SHA512 | SHA-512 | Ed25519   | MLS_256_MLKEM1024_CHACHA20POLY1305_SHA512_Ed25519   | 0xf00c | @hpke/ml-kem, @hpke/chacha20poly1305                                                |
| X-Wing                   | AES256GCM        | HKDF-SHA512 | SHA-512 | Ed25519   | MLS_256_XWING_AES256GCM_SHA512_Ed25519              | 0xf00d | @hpke/ml-kem, @noble/curves                                                         |
| X-Wing                   | CHACHA20POLY1305 | HKDF-SHA512 | SHA-512 | Ed25519   | MLS_256_XWING_CHACHA20POLY1305_SHA512_Ed25519       | 0xf00e | @hpke/ml-kem, @hpke/chacha20poly1305, @noble/curves                                 |
| ML-KEM-1024              | AES256GCM        | HKDF-SHA512 | SHA-512 | ML-DSA-87 | MLS_256_MLKEM1024_AES256GCM_SHA512_MLDSA87          | 0xf00f | @hpke/ml-kem                                                                        |
| ML-KEM-1024              | CHACHA20POLY1305 | HKDF-SHA512 | SHA-512 | ML-DSA-87 | MLS_256_MLKEM1024_CHACHA20POLY1305_SHA512_MLDSA87   | 0xf010 | @hpke/ml-kem, @hpke/chacha20poly1305                                                |
| X-Wing                   | AES256GCM        | HKDF-SHA512 | SHA-512 | ML-DSA-87 | MLS_256_XWING_AES256GCM_SHA512_MLDSA87              | 0xf011 | @hpke/ml-kem, @noble/curves                                                         |
| X-Wing                   | CHACHA20POLY1305 | HKDF-SHA512 | SHA-512 | ML-DSA-87 | MLS_256_XWING_CHACHA20POLY1305_SHA512_MLDSA87       | 0xf012 | @hpke/ml-kem, @hpke/chacha20poly1305, @noble/curves                                 |
| X-Wing                   | AES128GCM        | HKDF-SHA256 | SHA-256 | Ed25519   | MLS_256_XWING_AES128GCM_SHA256_Ed25519              | 0xf013 | @hpke/hybridkem-x-wing                                                              |
| X-Wing                   | CHACHA20POLY1305 | HKDF-SHA256 | SHA-256 | Ed25519   | MLS_256_XWING_CHACHA20POLY1305_SHA256_Ed25519       | 0xf014 | @hpke/hybridkem-x-wing, @hpke/chacha20poly1305, @noble/ciphers                      |
| X-Wing                   | AES128GCM        | HKDF-SHA256 | SHA-256 | ML-DSA-44 | MLS_256_XWING_AES128GCM_SHA256_MLDSA44              | 0xf015 | @hpke/hybridkem-x-wing, @noble/post-quantum                                         |
| X-Wing                   | CHACHA20POLY1305 | HKDF-SHA256 | SHA-256 | ML-DSA-44 | MLS_256_XWING_CHACHA20POLY1305_SHA256_MLDSA44       | 0xf016 | @hpke/hybridkem-x-wing, @hpke/chacha20poly1305, @noble/ciphers, @noble/post-quantum |
| X-Wing                   | AES256GCM        | HKDF-SHA256 | SHA-256 | ML-DSA-65 | MLS_256_XWING_AES256GCM_SHA256_MLDSA65              | 0xf017 | @hpke/hybridkem-x-wing, @noble/post-quantum                                         |
| X-Wing                   | CHACHA20POLY1305 | HKDF-SHA256 | SHA-256 | ML-DSA-65 | MLS_256_XWING_CHACHA20POLY1305_SHA256_MLDSA65       | 0xf018 | @hpke/hybridkem-x-wing, @hpke/chacha20poly1305, @noble/ciphers, @noble/post-quantum |

### Opting into draft post-quantum suites

`pqCryptoProvider` adds the eleven suites in [draft-ietf-mls-pq-ciphersuites-08](https://www.ietf.org/archive/id/draft-ietf-mls-pq-ciphersuites-08.html) to the default provider's suites. These wire IDs and algorithms may change. Agree on the draft version with your peers. Suites `0x0010`–`0x0017` use classical signatures and `0x0020`–`0x0022` use ML-DSA.

Install `@noble/post-quantum` and `@noble/hashes` for all draft suites. Add `@noble/curves` for P-256 or P-384 signatures and both `@hpke/chacha20poly1305` and `@noble/ciphers` for `0x0020`.

Draft IDs are absent from `defaultCapabilities()`. Include the selected ID explicitly when generating a KeyPackage and advertise only the suites your application supports.

```typescript
import { defaultCapabilities, generateKeyPackage, pqCiphersuites, pqCryptoProvider } from "ts-mls"

const id = pqCiphersuites.MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44
const cipherSuite = await pqCryptoProvider.getCiphersuiteImpl(id)
const keyPackage = await generateKeyPackage({
  cipherSuite,
  credential: { credentialType: 1, identity: new TextEncoder().encode("alice") },
  capabilities: { ...defaultCapabilities(), ciphersuites: [id] },
})
```

## ⚠️ Security Disclaimer

This library has not undergone a formal security audit. While care has been taken to implement the MLS protocol correctly and securely, it may contain undiscovered vulnerabilities. If you plan to use this library in a production or security-critical context, proceed with caution and consider conducting an independent security review.

## Basic Usage

```typescript
import {
  createApplicationMessage,
  createCommit,
  createGroup,
  defaultCredentialTypes,
  joinGroup,
  processMessage,
  processKeyPackage,
  getCiphersuiteImpl,
  Credential,
  defaultCapabilities,
  defaultLifetime,
  generateKeyPackage,
  MlsContext,
  encode,
  decode,
  mlsMessageEncoder,
  mlsMessageDecoder,
  protocolVersions,
  unsafeTestingAuthenticationService,
  wireformats,
  Proposal,
  zeroOutUint8Array,
} from "ts-mls"

const impl = await getCiphersuiteImpl("MLS_256_XWING_AES256GCM_SHA512_Ed25519")

const context: MlsContext = {
  cipherSuite: impl,
  authService: unsafeTestingAuthenticationService,
}

// alice generates her key package
const aliceCredential: Credential = {
  credentialType: defaultCredentialTypes.basic,
  identity: new TextEncoder().encode("alice"),
}
const alice = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })

const groupId = new TextEncoder().encode("group1")

// alice creates a new group
let aliceGroup = await createGroup({
  context,
  groupId,
  keyPackage: alice.publicPackage,
  privateKeyPackage: alice.privatePackage,
})

// bob generates his key package
const bobCredential: Credential = {
  credentialType: defaultCredentialTypes.basic,
  identity: new TextEncoder().encode("bob"),
}
const bob = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })

// bob sends keyPackage to alice
const keyPackageMessage = encode(mlsMessageEncoder, {
  keyPackage: bob.publicPackage,
  wireformat: wireformats.mls_key_package,
  version: protocolVersions.mls10,
})

// alice decodes bob's keyPackage
const decodedKeyPackage = decode(mlsMessageDecoder, keyPackageMessage)!

if (decodedKeyPackage.wireformat !== wireformats.mls_key_package) throw new Error("Expected key package")

// alice creates proposal to add bob
const addBobProposal: Proposal = await processKeyPackage({
  context,
  state: aliceGroup,
  keyPackage: decodedKeyPackage.keyPackage,
})

// alice commits
const commitResult = await createCommit({
  context,
  state: aliceGroup,
  extraProposals: [addBobProposal],
})

aliceGroup = commitResult.newState

// alice deletes the keys used to encrypt the commit message
commitResult.consumed.forEach(zeroOutUint8Array)

// alice sends welcome message to bob
const encodedWelcome = encode(mlsMessageEncoder, commitResult.welcome!)

// bob decodes the welcome message
const decodedWelcome = decode(mlsMessageDecoder, encodedWelcome)!

if (decodedWelcome.wireformat !== wireformats.mls_welcome) throw new Error("Expected welcome")

// bob creates his own group state
let bobGroup = await joinGroup({
  context,
  welcome: decodedWelcome.welcome,
  keyPackage: bob.publicPackage,
  privateKeys: bob.privatePackage,
  ratchetTree: aliceGroup.ratchetTree,
})

const messageToBob = new TextEncoder().encode("Hello bob!")

// alice creates a message to the group
const aliceCreateMessageResult = await createApplicationMessage({
  context,
  state: aliceGroup,
  message: messageToBob,
})

aliceGroup = aliceCreateMessageResult.newState

// alice deletes the keys used to encrypt the application message
aliceCreateMessageResult.consumed.forEach(zeroOutUint8Array)

// alice sends the message to bob
const encodedPrivateMessageAlice = encode(mlsMessageEncoder, aliceCreateMessageResult.message)

// bob decodes the message
const decodedPrivateMessageAlice = decode(mlsMessageDecoder, encodedPrivateMessageAlice)!

if (decodedPrivateMessageAlice.wireformat !== wireformats.mls_private_message)
  throw new Error("Expected private message")

// bob receives the message
const bobProcessMessageResult = await processMessage({
  context,
  state: bobGroup,
  message: decodedPrivateMessageAlice,
})

bobGroup = bobProcessMessageResult.newState

if (bobProcessMessageResult.kind === "newState") throw new Error("Expected application message")

// bob deletes the keys used to decrypt the application message
bobProcessMessageResult.consumed.forEach(zeroOutUint8Array)

console.log(bobProcessMessageResult.message)
```

## Documentation

Please visit the [/docs directory](docs#readme) for further documentation on different scenarios.

## Contributing

We welcome contributions! Please read our [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines on how to set up your environment, run checks, and submit changes.

# License

[MIT](LICENSE)
