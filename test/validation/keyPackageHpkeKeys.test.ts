import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { createGroup } from "../../src/clientState.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { createCommit } from "../../src/createCommit.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { signWithLabel } from "../../src/crypto/signature.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { generateKeyPackage, keyPackageTBSEncoder } from "../../src/keyPackage.js"
import { signLeafNodeKeyPackage } from "../../src/leafNode.js"
import { ValidationError } from "../../src/mlsError.js"
import { processKeyPackage } from "../../src/processMessages.js"

function offCurve(key: Uint8Array): Uint8Array {
  // The correct length and uncompressed prefix, but (0, 0) is off the curve.
  const invalid = new Uint8Array(key.length)
  invalid[0] = 0x04
  return invalid
}

function lowOrder(key: Uint8Array): Uint8Array {
  return new Uint8Array(key.length)
}

function noncanonicalMlKem(key: Uint8Array): Uint8Array {
  // Set the first 12-bit coefficient to 4095, outside the valid range 0–3328.
  const invalid = key.slice()
  invalid[0] = 0xff
  invalid[1] = invalid[1]! | 0x0f
  return invalid
}

describe.each([
  ["MLS_128_DHKEMP256_AES128GCM_SHA256_P256", "off-curve point", offCurve],
  ["MLS_256_DHKEMP384_AES256GCM_SHA384_P384", "off-curve point", offCurve],
  ["MLS_256_DHKEMP521_AES256GCM_SHA512_P521", "off-curve point", offCurve],
  ["MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", "low-order point", lowOrder],
  ["MLS_256_DHKEMX448_AES256GCM_SHA512_Ed448", "low-order point", lowOrder],
  ["MLS_128_MLKEM512_AES128GCM_SHA256_Ed25519", "noncanonical ML-KEM coefficient", noncanonicalMlKem],
  ["MLS_256_MLKEM768_AES256GCM_SHA384_Ed25519", "noncanonical ML-KEM coefficient", noncanonicalMlKem],
  ["MLS_256_MLKEM1024_AES256GCM_SHA512_Ed25519", "noncanonical ML-KEM coefficient", noncanonicalMlKem],
  ["MLS_256_XWING_AES256GCM_SHA512_Ed25519", "noncanonical ML-KEM component", noncanonicalMlKem],
  [
    "MLS_256_XWING_AES256GCM_SHA512_Ed25519",
    "low-order X25519 component",
    (key: Uint8Array) => key.slice().fill(0, -32),
  ],
] as const)("KeyPackage HPKE keys in %s with a %s", (suite, _invalidity, makeInvalid) => {
  test.for(["init_key", "leaf_node.encryption_key"] as const)("rejects an invalid %s", async (field, { expect }) => {
    const cipherSuite = await getCiphersuiteImpl(suite)
    const context = { cipherSuite, authService: unsafeTestingAuthenticationService }
    const makeMember = (identity: number) =>
      generateKeyPackage({
        credential: { credentialType: defaultCredentialTypes.basic, identity: new Uint8Array([identity]) },
        cipherSuite,
      })
    const alice = await makeMember(1)
    const state = await createGroup({
      context,
      groupId: new Uint8Array([1]),
      keyPackage: alice.publicPackage,
      privateKeyPackage: alice.privatePackage,
    })
    const bob = await makeMember(2)
    const keyPackage = bob.publicPackage
    const signingKey = bob.privatePackage.signaturePrivateKey
    if (field === "init_key") {
      keyPackage.initKey = makeInvalid(keyPackage.initKey)
    } else {
      keyPackage.leafNode = await signLeafNodeKeyPackage(
        { ...keyPackage.leafNode, hpkePublicKey: makeInvalid(keyPackage.leafNode.hpkePublicKey) },
        signingKey,
        cipherSuite.signature,
      )
    }
    keyPackage.signature = await signWithLabel(
      signingKey,
      "KeyPackageTBS",
      encode(keyPackageTBSEncoder, keyPackage),
      cipherSuite.signature,
    )

    const error = new ValidationError(`Invalid KeyPackage ${field}`)
    await expect.soft(processKeyPackage({ context, state, keyPackage }).then(() => undefined)).rejects.toThrow(error)
    await expect(
      createCommit({
        context,
        state,
        extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage } }],
      }).then(() => undefined),
    ).rejects.toThrow(error)
  })
})
