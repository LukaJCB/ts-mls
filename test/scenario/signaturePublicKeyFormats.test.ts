import { p256, p384, p521 } from "@noble/curves/nist.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { createGroup, joinGroup } from "../../src/clientState.js"
import { decode } from "../../src/codec/tlsDecoder.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { createCommit } from "../../src/createCommit.js"
import { createApplicationMessage } from "../../src/createMessage.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { generateKeyPackageWithKey, keyPackageDecoder, keyPackageEncoder } from "../../src/keyPackage.js"
import { processKeyPackage, processMessage } from "../../src/processMessages.js"

describe.each([
  { cipherSuite: "MLS_128_DHKEMP256_AES128GCM_SHA256_P256", curve: p256, uncompressedLength: 65 },
  { cipherSuite: "MLS_256_DHKEMP384_AES256GCM_SHA384_P384", curve: p384, uncompressedLength: 97 },
  { cipherSuite: "MLS_256_DHKEMP521_AES256GCM_SHA512_P521", curve: p521, uncompressedLength: 133 },
] as const)("$cipherSuite signature key formats", ({ cipherSuite, curve, uncompressedLength }) => {
  test.for([
    { creatorFormat: "compressed", joinerFormat: "uncompressed" },
    { creatorFormat: "uncompressed", joinerFormat: "compressed" },
  ] as const)(
    "$creatorFormat creator adds a $joinerFormat KeyPackage",
    async ({ creatorFormat, joinerFormat }, { expect }) => {
      const impl = await getCiphersuiteImpl(cipherSuite)
      const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
      const makeMember = async (identity: string, format: "compressed" | "uncompressed") => {
        const keys = await impl.signature.keygen()
        const compressed = format === "compressed"
        const publicKey = compressed ? curve.getPublicKey(keys.signKey, true) : keys.publicKey
        const member = await generateKeyPackageWithKey({
          credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(identity) },
          signatureKeyPair: { ...keys, publicKey },
          cipherSuite: impl,
        })
        const publicPackage = decode(keyPackageDecoder, encode(keyPackageEncoder, member.publicPackage))
        if (publicPackage === undefined) throw new Error("Could not decode KeyPackage")

        expect(publicPackage.leafNode.signaturePublicKey).toStrictEqual(publicKey)
        expect(publicKey).toHaveLength(compressed ? (uncompressedLength + 1) / 2 : uncompressedLength)
        if (compressed) expect([0x02, 0x03]).toContain(publicKey[0])
        else expect(publicKey[0]).toBe(0x04)

        return { ...member, publicPackage }
      }

      const alice = await makeMember("alice", creatorFormat)
      const bob = await makeMember("bob", joinerFormat)
      const aliceGroup = await createGroup({
        context,
        groupId: new TextEncoder().encode("signature-key-formats"),
        keyPackage: alice.publicPackage,
        privateKeyPackage: alice.privatePackage,
      })
      const addBob = await processKeyPackage({ context, state: aliceGroup, keyPackage: bob.publicPackage })
      const committed = await createCommit({ context, state: aliceGroup, extraProposals: [addBob] })
      const bobGroup = await joinGroup({
        context,
        welcome: committed.welcome!.welcome,
        keyPackage: bob.publicPackage,
        privateKeys: bob.privatePackage,
        ratchetTree: committed.newState.ratchetTree,
      })
      expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(committed.newState.keySchedule.epochAuthenticator)

      const states = [committed.newState, bobGroup]
      for (const sender of [0, 1]) {
        const receiver = 1 - sender
        const message = new TextEncoder().encode(`Hello from member ${sender}`)
        const sent = await createApplicationMessage({ context, state: states[sender]!, message })
        const received = await processMessage({ context, state: states[receiver]!, message: sent.message })
        if (received.kind === "newState") throw new Error("Expected application message")

        expect(received.message).toStrictEqual(message)
        expect(received.senderLeafIndex).toBe(sender)
        states[sender] = sent.newState
        states[receiver] = received.newState
      }
    },
  )
})
