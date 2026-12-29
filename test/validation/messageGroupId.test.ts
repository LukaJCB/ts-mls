import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { clientStateEncoder, createGroup } from "../../src/clientState.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { createGroupInfoWithExternalPub } from "../../src/createCommit.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultExtensionTypes } from "../../src/defaultExtensionType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { GroupContextExtension } from "../../src/extension.js"
import { proposeAddExternal, proposeExternal } from "../../src/externalProposal.js"
import { acceptAll } from "../../src/incomingMessageAction.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ValidationError } from "../../src/mlsError.js"
import { processMessage } from "../../src/processMessages.js"
import { wireformats } from "../../src/wireformat.js"

test.concurrent.for(["new_member_proposal", "external"] as const)(
  "Rejects an Add for another group from %s",
  async (senderType, { expect }) => {
    const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
    const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
    const makeKeyPackage = (identity: string) =>
      generateKeyPackage({
        credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(identity) },
        cipherSuite: impl,
      })
    const alice = await makeKeyPackage("alice")
    const bob = await makeKeyPackage("bob")
    const charlie = await makeKeyPackage("charlie")
    const extensions: GroupContextExtension[] =
      senderType === "external"
        ? [
            {
              extensionType: defaultExtensionTypes.external_senders,
              extensionData: [
                {
                  credential: charlie.publicPackage.leafNode.credential,
                  signaturePublicKey: charlie.publicPackage.leafNode.signaturePublicKey,
                },
              ],
            },
          ]
        : []
    const groupA = await createGroup({
      context,
      groupId: new TextEncoder().encode("group-a"),
      keyPackage: alice.publicPackage,
      privateKeyPackage: alice.privatePackage,
      extensions,
    })
    const groupB = await createGroup({
      context,
      groupId: new TextEncoder().encode("group-b"),
      keyPackage: bob.publicPackage,
      privateKeyPackage: bob.privatePackage,
      extensions,
    })
    expect(groupA.groupContext.epoch).toBe(groupB.groupContext.epoch)

    // Sign a proposal for A; changing its group ID afterward would only test signature verification.
    const groupInfo = await createGroupInfoWithExternalPub(groupA, [], impl)
    const message =
      senderType === "new_member_proposal"
        ? await proposeAddExternal(groupInfo, charlie.publicPackage, charlie.privatePackage, impl)
        : await proposeExternal(
            groupInfo,
            { proposalType: defaultProposalTypes.add, add: { keyPackage: charlie.publicPackage } },
            charlie.publicPackage.leafNode.signaturePublicKey,
            charlie.privatePackage.signaturePrivateKey,
            impl,
          )
    if (message.wireformat !== wireformats.mls_public_message) throw new Error("Expected public message")

    const accepted = await processMessage({ context, state: groupA, message })
    expect(Object.keys(accepted.newState.unappliedProposals)).toHaveLength(1)

    // The signer is also authorized in B, so authentication alone cannot reject the proposal.
    const before = encode(clientStateEncoder, groupB)
    const callback = vi.fn(acceptAll)
    await expect(processMessage({ context, state: groupB, message, callback })).rejects.toThrow(
      new ValidationError("Group ID mismatch"),
    )
    expect(callback).not.toHaveBeenCalled()
    expect(encode(clientStateEncoder, groupB)).toStrictEqual(before)
  },
)
