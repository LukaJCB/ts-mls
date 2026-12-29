import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { ClientState, clientStateEncoder, createGroup, joinGroup, nextEpochContext } from "../../src/clientState.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { contentTypes } from "../../src/contentType.js"
import { createCommit } from "../../src/createCommit.js"
import { createProposal } from "../../src/createMessage.js"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { createConfirmationTag, createContentCommitSignature } from "../../src/framedContent.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { initializeEpoch } from "../../src/keySchedule.js"
import { MlsPublicMessage } from "../../src/message.js"
import { protectPublicMessage } from "../../src/messageProtectionPublic.js"
import { ValidationError } from "../../src/mlsError.js"
import { computePskSecret, PskId, pskTypes, resumptionPSKUsages } from "../../src/presharedkey.js"
import { processMessage } from "../../src/processMessages.js"
import { ProposalPSK } from "../../src/proposal.js"
import { proposalOrRefTypes } from "../../src/proposalOrRefType.js"
import { senderTypes } from "../../src/sender.js"
import { wireformats } from "../../src/wireformat.js"
import { bytesToBase64 } from "../../src/util/byteArray.js"

async function setup() {
  const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
  const makeKeyPackage = (identity: string) =>
    generateKeyPackage({
      credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(identity) },
      cipherSuite: impl,
    })
  const alice = await makeKeyPackage("alice")
  const bob = await makeKeyPackage("bob")
  const initial = await createGroup({
    context,
    groupId: new TextEncoder().encode("psk-validation"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })
  const added = await createCommit({
    context,
    state: initial,
    extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
    ratchetTreeExtension: true,
  })
  const bobState = await joinGroup({
    context,
    welcome: added.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })
  return { impl, context, aliceState: added.newState, bobState }
}

// Construct an authenticated Commit without the creator's proposal validation so receipt is tested independently.
async function signPskCommit(
  state: ClientState,
  proposal: ProposalPSK,
  impl: CiphersuiteImpl,
  secret = state.keySchedule.resumptionPsk,
) {
  const { signature, framedContent } = await createContentCommitSignature(
    state.groupContext,
    "mls_public_message",
    { proposals: [{ proposalOrRefType: proposalOrRefTypes.proposal, proposal }], path: undefined },
    { senderType: senderTypes.member, leafIndex: state.privatePath.leafIndex },
    new Uint8Array(),
    state.signaturePrivateKey,
    impl.signature,
  )
  const groupContext = await nextEpochContext(
    state.groupContext,
    "mls_public_message",
    framedContent,
    signature,
    state.groupContext.treeHash,
    state.confirmationTag,
    impl.hash,
  )
  const pskSecret = await computePskSecret([[proposal.psk.preSharedKeyId, secret]], impl)
  const epoch = await initializeEpoch(
    state.keySchedule.initSecret,
    new Uint8Array(impl.kdf.size),
    groupContext,
    pskSecret,
    impl.kdf,
  )
  const confirmationTag = await createConfirmationTag(
    epoch.keySchedule.confirmationKey,
    groupContext.confirmedTranscriptHash,
    impl.hash,
  )
  const message: MlsPublicMessage = {
    wireformat: wireformats.mls_public_message,
    version: state.groupContext.version,
    publicMessage: await protectPublicMessage(
      state.keySchedule.membershipKey,
      state.groupContext,
      {
        wireformat: wireformats.mls_public_message,
        content: framedContent,
        auth: { contentType: contentTypes.commit, signature, confirmationTag },
      },
      impl,
    ),
  }
  return { message, keySchedule: epoch.keySchedule }
}

const invalidPsks = [
  {
    name: "empty nonce",
    usage: resumptionPSKUsages.application,
    nonceDelta: undefined,
    error: "PSK nonce must have length KDF.Nh",
  },
  {
    name: "short nonce",
    usage: resumptionPSKUsages.application,
    nonceDelta: -1,
    error: "PSK nonce must have length KDF.Nh",
  },
  {
    name: "long nonce",
    usage: resumptionPSKUsages.application,
    nonceDelta: 1,
    error: "PSK nonce must have length KDF.Nh",
  },
  {
    name: "branch usage",
    usage: resumptionPSKUsages.branch,
    nonceDelta: 0,
    error: "Resumption PSK usage branch is only allowed when branching",
  },
  {
    name: "reinit usage",
    usage: resumptionPSKUsages.reinit,
    nonceDelta: 0,
    error: "Resumption PSK usage reinit is only allowed when reinitializing",
  },
]

test.concurrent.for(invalidPsks)(
  "Ordinary commit creation rejects $name",
  async ({ usage, nonceDelta, error }, { expect }) => {
    const { impl, context, aliceState } = await setup()
    const preSharedKeyId: PskId = {
      psktype: pskTypes.resumption,
      usage,
      pskGroupId: aliceState.groupContext.groupId,
      pskEpoch: aliceState.groupContext.epoch,
      pskNonce: impl.rng.randomBytes(nonceDelta === undefined ? 0 : impl.kdf.size + nonceDelta),
    }
    await expect(
      createCommit({
        context,
        state: aliceState,
        extraProposals: [{ proposalType: defaultProposalTypes.psk, psk: { preSharedKeyId } }],
      }).then(() => undefined),
    ).rejects.toThrow(new ValidationError(error))
  },
)

test.concurrent.for(invalidPsks)(
  "Ordinary commit receipt rejects $name",
  async ({ usage, nonceDelta, error }, { expect }) => {
    const { impl, context, aliceState, bobState } = await setup()
    const preSharedKeyId: PskId = {
      psktype: pskTypes.resumption,
      usage,
      pskGroupId: aliceState.groupContext.groupId,
      pskEpoch: aliceState.groupContext.epoch,
      pskNonce: impl.rng.randomBytes(nonceDelta === undefined ? 0 : impl.kdf.size + nonceDelta),
    }
    const { message } = await signPskCommit(
      aliceState,
      { proposalType: defaultProposalTypes.psk, psk: { preSharedKeyId } },
      impl,
    )
    const before = encode(clientStateEncoder, bobState)
    await expect(processMessage({ context, state: bobState, message }).then(() => undefined)).rejects.toThrow(
      new ValidationError(error),
    )
    expect(encode(clientStateEncoder, bobState)).toStrictEqual(before)
  },
)

test.concurrent.for(invalidPsks)(
  "Standalone PSK proposal receipt rejects $name",
  async ({ usage, nonceDelta, error }, { expect }) => {
    const { impl, context, aliceState, bobState } = await setup()
    const proposed = await createProposal({
      context,
      state: aliceState,
      wireAsPublicMessage: true,
      proposal: {
        proposalType: defaultProposalTypes.psk,
        psk: {
          preSharedKeyId: {
            psktype: pskTypes.resumption,
            usage,
            pskGroupId: aliceState.groupContext.groupId,
            pskEpoch: aliceState.groupContext.epoch,
            pskNonce: impl.rng.randomBytes(nonceDelta === undefined ? 0 : impl.kdf.size + nonceDelta),
          },
        },
      },
    })
    const before = encode(clientStateEncoder, bobState)
    await expect(
      processMessage({ context, state: bobState, message: proposed.message }).then(() => undefined),
    ).rejects.toThrow(new ValidationError(error))
    expect(encode(clientStateEncoder, bobState)).toStrictEqual(before)
  },
)

test.concurrent.for(["creation", "receipt"] as const)(
  "Ordinary commit %s rejects an empty external PSK nonce",
  async (operation, { expect }) => {
    const { impl, context, aliceState, bobState } = await setup()
    const pskId = new TextEncoder().encode("external-psk")
    const secret = impl.rng.randomBytes(impl.kdf.size)
    const pskContext = { ...context, externalPsks: { [bytesToBase64(pskId)]: secret } }
    const proposal: ProposalPSK = {
      proposalType: defaultProposalTypes.psk,
      psk: { preSharedKeyId: { psktype: pskTypes.external, pskId, pskNonce: new Uint8Array() } },
    }
    const before = encode(clientStateEncoder, bobState)
    const result =
      operation === "creation"
        ? createCommit({ context: pskContext, state: aliceState, extraProposals: [proposal] })
        : processMessage({
            context: pskContext,
            state: bobState,
            message: (await signPskCommit(aliceState, proposal, impl, secret)).message,
          })
    await expect(result.then(() => undefined)).rejects.toThrow(new ValidationError("PSK nonce must have length KDF.Nh"))
    expect(encode(clientStateEncoder, bobState)).toStrictEqual(before)
  },
)

test("Ordinary commit receipt accepts a valid application resumption PSK", async () => {
  const { impl, context, aliceState, bobState } = await setup()
  const proposal: ProposalPSK = {
    proposalType: defaultProposalTypes.psk,
    psk: {
      preSharedKeyId: {
        psktype: pskTypes.resumption,
        usage: resumptionPSKUsages.application,
        pskGroupId: aliceState.groupContext.groupId,
        pskEpoch: aliceState.groupContext.epoch,
        pskNonce: impl.rng.randomBytes(impl.kdf.size),
      },
    },
  }
  const signed = await signPskCommit(aliceState, proposal, impl)
  const created = await createCommit({
    context,
    state: aliceState,
    extraProposals: [proposal],
    wireAsPublicMessage: true,
  })
  expect(signed.keySchedule).toStrictEqual(created.newState.keySchedule)
  const received = await processMessage({ context, state: bobState, message: signed.message })
  expect(received.newState.keySchedule).toStrictEqual(signed.keySchedule)
})
