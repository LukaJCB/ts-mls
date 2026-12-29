import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { clientStateEncoder, createGroup, joinGroup } from "../../src/clientState.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { createCommit, createGroupInfoWithExternalPub } from "../../src/createCommit.js"
import { createProposal } from "../../src/createMessage.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultExtensionTypes } from "../../src/defaultExtensionType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { GroupContextExtension } from "../../src/extension.js"
import { proposeAddExternal, proposeExternal } from "../../src/externalProposal.js"
import { GroupInfo } from "../../src/groupInfo.js"
import { acceptAll } from "../../src/incomingMessageAction.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ValidationError } from "../../src/mlsError.js"
import { processMessage } from "../../src/processMessages.js"
import { ProposalGroupContextExtensions } from "../../src/proposal.js"
import { wireformats } from "../../src/wireformat.js"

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
  const admin = await makeKeyPackage("admin")
  const extensions: GroupContextExtension[] = [
    {
      extensionType: defaultExtensionTypes.external_senders,
      extensionData: [
        {
          credential: admin.publicPackage.leafNode.credential,
          signaturePublicKey: admin.publicPackage.leafNode.signaturePublicKey,
        },
      ],
    },
  ]
  const initial = await createGroup({
    context,
    groupId: new TextEncoder().encode("external-proposal-validation"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
    extensions,
  })
  const added = await createCommit({
    context,
    state: initial,
    extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
    ratchetTreeExtension: true,
  })
  const aliceState = added.newState
  const bobState = await joinGroup({
    context,
    welcome: added.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })
  return { impl, context, admin, aliceState, bobState, makeKeyPackage }
}

test.concurrent.for(["new_member_proposal", "external"] as const)(
  "Rejects a future-epoch Add from %s before invoking the callback",
  async (senderType, { expect }) => {
    const { impl, context, admin, aliceState, bobState, makeKeyPackage } = await setup()
    const charlie = await makeKeyPackage("charlie")
    const propose = (groupInfo: GroupInfo) =>
      senderType === "new_member_proposal"
        ? proposeAddExternal(groupInfo, charlie.publicPackage, charlie.privatePackage, impl)
        : proposeExternal(
            groupInfo,
            { proposalType: defaultProposalTypes.add, add: { keyPackage: charlie.publicPackage } },
            admin.publicPackage.leafNode.signaturePublicKey,
            admin.privatePackage.signaturePrivateKey,
            impl,
          )

    const currentMessage = await propose(await createGroupInfoWithExternalPub(aliceState, [], impl))
    if (currentMessage.wireformat !== wireformats.mls_public_message) throw new Error("Expected public message")
    const accepted = await processMessage({ context, state: bobState, message: currentMessage })
    expect(Object.keys(accepted.newState.unappliedProposals)).toHaveLength(1)

    // Advance the sender's group so the proposal has an authentic signature for a future epoch.
    const advanced = await createCommit({ context, state: aliceState })
    const futureMessage = await propose(await createGroupInfoWithExternalPub(advanced.newState, [], impl))
    if (futureMessage.wireformat !== wireformats.mls_public_message) throw new Error("Expected public message")
    expect(futureMessage.publicMessage.content.groupId).toStrictEqual(bobState.groupContext.groupId)
    expect(futureMessage.publicMessage.content.epoch).toBe(bobState.groupContext.epoch + 1n)

    const before = encode(clientStateEncoder, bobState)
    const callback = vi.fn(acceptAll)
    await expect(processMessage({ context, state: bobState, message: futureMessage, callback })).rejects.toThrow(
      new ValidationError("Could not validate epoch"),
    )
    expect(callback).not.toHaveBeenCalled()
    expect(encode(clientStateEncoder, bobState)).toStrictEqual(before)
  },
)

test("Accepts and commits GroupContextExtensions from an authorized external sender", async () => {
  const { impl, context, admin, aliceState, bobState } = await setup()
  const extensions: GroupContextExtension[] = [
    ...aliceState.groupContext.extensions,
    {
      extensionType: defaultExtensionTypes.required_capabilities,
      extensionData: { extensionTypes: [], proposalTypes: [], credentialTypes: [] },
    },
  ]
  const proposal: ProposalGroupContextExtensions = {
    proposalType: defaultProposalTypes.group_context_extensions,
    groupContextExtensions: { extensions },
  }

  // The same extension change is valid when proposed by an existing member.
  const memberProposal = await createProposal({ context, state: aliceState, proposal, wireAsPublicMessage: true })
  const memberResult = await processMessage({ context, state: bobState, message: memberProposal.message })
  expect(Object.keys(memberResult.newState.unappliedProposals)).toHaveLength(1)

  const groupInfo = await createGroupInfoWithExternalPub(aliceState, [], impl)
  const message = await proposeExternal(
    groupInfo,
    proposal,
    admin.publicPackage.leafNode.signaturePublicKey,
    admin.privatePackage.signaturePrivateKey,
    impl,
  )
  if (message.wireformat !== wireformats.mls_public_message) throw new Error("Expected public message")
  const aliceResult = await processMessage({ context, state: aliceState, message })
  const bobResult = await processMessage({ context, state: bobState, message })
  expect(Object.values(aliceResult.newState.unappliedProposals)).toStrictEqual([
    { proposal, senderLeafIndex: undefined },
  ])
  expect(Object.values(bobResult.newState.unappliedProposals)).toStrictEqual([{ proposal, senderLeafIndex: undefined }])

  const committed = await createCommit({ context, state: aliceResult.newState })
  const received = await processMessage({ context, state: bobResult.newState, message: committed.commit })
  expect(committed.newState.groupContext.extensions).toStrictEqual(extensions)
  expect(received.newState.groupContext.extensions).toStrictEqual(extensions)
  expect(received.newState.keySchedule.epochAuthenticator).toStrictEqual(
    committed.newState.keySchedule.epochAuthenticator,
  )
})
