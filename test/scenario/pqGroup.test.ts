import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js"
import {
  createCommit,
  createGroup,
  defaultCapabilities,
  defaultCredentialTypes,
  defaultProposalTypes,
  generateKeyPackage,
  joinGroup,
  mlsMessageDecoder,
  pqCiphersuites,
  pqCryptoProvider,
  processMessage,
  unsafeTestingAuthenticationService,
  wireformats,
} from "../../src/index.js"
import { testEveryoneCanMessageEveryone } from "./common.js"
import fixture from "../fixtures/pq-group/openmls.json"

async function context(id: number) {
  return { cipherSuite: await pqCryptoProvider.getCiphersuiteImpl(id), authService: unsafeTestingAuthenticationService }
}

describe("Draft PQ cipher suites", () => {
  test.each(Object.entries(pqCiphersuites))("%s: create, add, message, update", async (_, id) => {
    const ctx = await context(id)
    const kp = async (name: string) =>
      generateKeyPackage({
        credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(name) },
        cipherSuite: ctx.cipherSuite,
        capabilities: { ...defaultCapabilities(), ciphersuites: [id] },
      })
    const alice = await kp("alice")
    const bob = await kp("bob")
    const aliceGroup = await createGroup({
      context: ctx,
      groupId: new TextEncoder().encode("pq-group"),
      keyPackage: alice.publicPackage,
      privateKeyPackage: alice.privatePackage,
    })
    const add = await createCommit({
      context: ctx,
      state: aliceGroup,
      ratchetTreeExtension: true,
      extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
    })
    const bobGroup = await joinGroup({
      context: ctx,
      welcome: add.welcome!.welcome,
      keyPackage: bob.publicPackage,
      privateKeys: bob.privatePackage,
    })
    const { updatedGroups } = await testEveryoneCanMessageEveryone([add.newState, bobGroup], ctx.cipherSuite)
    const update = await createCommit({ context: ctx, state: updatedGroups[1]! })
    const processed = await processMessage({ context: ctx, state: updatedGroups[0]!, message: update.commit })
    if (processed.kind !== "newState") throw new Error("Expected commit")
    expect(processed.newState.keySchedule.epochAuthenticator).toStrictEqual(
      update.newState.keySchedule.epochAuthenticator,
    )
    await testEveryoneCanMessageEveryone([processed.newState, update.newState], ctx.cipherSuite)
  })
})

function decode(hex: string) {
  const decoded = mlsMessageDecoder(hexToBytes(hex), 0)
  if (decoded === undefined) throw new Error("Could not decode MLSMessage")
  return decoded[0]
}

function privateMessage(hex: string) {
  const msg = decode(hex)
  if (msg.wireformat !== wireformats.mls_private_message) throw new Error("Expected private message")
  return msg
}

// OpenMLS d8f4c85cd43e8ee62723e4ba1d28ec618dd90562 (openmls_rust_crypto)
// added a ts-mls KeyPackage and sent messages before and after a self-update.
// Bob's private keys are test-only.
test("joins an OpenMLS group by Welcome and follows its messages and update path", async () => {
  const ctx = await context(0x0020)
  const kp = decode(fixture.bobKeyPackage)
  const welcome = decode(fixture.welcome)
  if (kp.wireformat !== wireformats.mls_key_package) throw new Error("Expected key package")
  if (welcome.wireformat !== wireformats.mls_welcome) throw new Error("Expected welcome")

  let state = await joinGroup({
    context: ctx,
    welcome: welcome.welcome,
    keyPackage: kp.keyPackage,
    privateKeys: {
      initPrivateKey: hexToBytes(fixture.bobPrivateKeys.initPrivateKey),
      hpkePrivateKey: hexToBytes(fixture.bobPrivateKeys.hpkePrivateKey),
      signaturePrivateKey: hexToBytes(fixture.bobPrivateKeys.signaturePrivateKey),
    },
  })
  expect(state.groupContext.cipherSuite).toBe(0x0020)
  expect(bytesToHex(state.keySchedule.epochAuthenticator)).toBe(fixture.epochAuthenticator1)

  const app1 = await processMessage({ context: ctx, state, message: privateMessage(fixture.app1) })
  if (app1.kind !== "applicationMessage") throw new Error("Expected application message")
  expect(new TextDecoder().decode(app1.message)).toBe(fixture.app1Plaintext)
  state = app1.newState

  const commit = await processMessage({ context: ctx, state, message: privateMessage(fixture.commit) })
  if (commit.kind !== "newState") throw new Error("Expected commit")
  state = commit.newState
  expect(bytesToHex(state.keySchedule.epochAuthenticator)).toBe(fixture.epochAuthenticator2)

  const app2 = await processMessage({ context: ctx, state, message: privateMessage(fixture.app2) })
  if (app2.kind !== "applicationMessage") throw new Error("Expected application message")
  expect(new TextDecoder().decode(app2.message)).toBe(fixture.app2Plaintext)
})
