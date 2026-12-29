import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup } from "../../src/clientState.js"
import { createUpdateProposal } from "../../src/createMessage.js"
import { Credential, credentialEquals } from "../../src/credential.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ProposalAdd } from "../../src/proposal.js"
import { updateLeafKey } from "../../src/privateKeyPath.js"
import { getOwnLeafNode } from "../../src/clientState.js"
import { fastEqual } from "../../src/util/byteArray.js"
import { checkHpkeKeysMatch } from "../crypto/keyMatch.js"
import {
  createCommitEnsureNoMutation,
  processMessageEnsureNoMutation,
  testEveryoneCanMessageEveryone,
} from "./common.js"
import { acceptAll } from "../../src/incomingMessageAction.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { wireformats } from "../../src/wireformat.js"
import { AuthenticationService, unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { generateSignatureKeyPair } from "../../src/signatureKeyPair.js"
import { defaultExtensionTypes } from "../../src/defaultExtensionType.js"
import { defaultCapabilities } from "../../src/defaultCapabilities.js"
import { CryptoVerificationError, encode } from "../../src/index.js"
import { capabilitiesEncoder } from "../../src/capabilities.js"
import { extensionEncoder } from "../../src/extension.js"
import { varLenTypeEncoder } from "../../src/codec/variableLength.js"
import { AuthenticationError, CryptoError } from "../../src/mlsError.js"

test.concurrent.for(Object.keys(ciphersuites))(`Update Proposal %s`, async (cs, { expect }) => {
  await updateProposalRoundtrip(cs as CiphersuiteName, true, expect)
  await updateProposalRoundtrip(cs as CiphersuiteName, false, expect)
})

test.concurrent.for(Object.keys(ciphersuites))(`Update Proposal from leaf index zero %s`, async (cs, { expect }) => {
  await updateProposalFromLeafZero(cs as CiphersuiteName, true, expect)
  await updateProposalFromLeafZero(cs as CiphersuiteName, false, expect)
})

// The member at leaf index 0 sends an Update proposal by reference and another member commits it
async function updateProposalFromLeafZero(cipherSuite: CiphersuiteName, publicMessage: boolean, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const preferredWireformat = publicMessage ? wireformats.mls_public_message : wireformats.mls_private_message

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })

  let aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId: new TextEncoder().encode("group1"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })

  const addBob: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: bob.publicPackage },
  }

  const addBobCommit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
    extraProposals: [addBob],
    ratchetTreeExtension: true,
  })
  aliceGroup = addBobCommit.newState

  let bobGroup = await joinGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    welcome: addBobCommit.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })
  expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(aliceGroup.keySchedule.epochAuthenticator)

  expect(aliceGroup.privatePath.leafIndex).toBe(0)
  expect(bobGroup.privatePath.leafIndex).toBe(1)

  const aliceOldPub = getOwnLeafNode(aliceGroup).hpkePublicKey

  const aliceUpdate = await createUpdateProposal({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
  })
  aliceGroup = aliceUpdate.newState

  if (aliceUpdate.message.wireformat !== preferredWireformat) throw new Error(`Expected ${preferredWireformat} message`)
  expect(fastEqual(aliceUpdate.newLeafKeypair.hpkePublicKey, aliceOldPub)).toBe(false)

  aliceGroup = {
    ...aliceGroup,
    privatePath: updateLeafKey(aliceGroup.privatePath, aliceUpdate.newLeafKeypair.hpkePrivateKey),
  }

  // bob must accept the proposal even though its sender sits at leaf index 0
  const bobProcessProposal = await processMessageEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: bobGroup,
    message: aliceUpdate.message,
    callback: acceptAll,
  })
  bobGroup = bobProcessProposal.newState
  expect(Object.keys(bobGroup.unappliedProposals).length).toBe(1)

  const bobCommit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: bobGroup,
    wireAsPublicMessage: publicMessage,
    ratchetTreeExtension: false,
  })
  bobGroup = bobCommit.newState
  if (bobCommit.commit.wireformat !== preferredWireformat) throw new Error(`Expected ${preferredWireformat} message`)

  const aliceProcessCommit = await processMessageEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    message: bobCommit.commit,
    callback: acceptAll,
  })
  aliceGroup = aliceProcessCommit.newState

  const aliceLeafAfter = getOwnLeafNode(aliceGroup)
  expect(fastEqual(aliceLeafAfter.hpkePublicKey, aliceUpdate.newLeafKeypair.hpkePublicKey)).toBe(true)

  expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(aliceGroup.keySchedule.epochAuthenticator)
  expect(aliceGroup.unappliedProposals).toEqual({})
  expect(bobGroup.unappliedProposals).toEqual({})

  await checkHpkeKeysMatch(aliceGroup, impl, expect)
  await checkHpkeKeysMatch(bobGroup, impl, expect)
  await testEveryoneCanMessageEveryone([aliceGroup, bobGroup], impl, expect)
}

async function updateProposalRoundtrip(cipherSuite: CiphersuiteName, publicMessage: boolean, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const preferredWireformat = publicMessage ? wireformats.mls_public_message : wireformats.mls_private_message

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })

  let aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId: new TextEncoder().encode("group1"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })

  const addBob: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: bob.publicPackage },
  }

  const addBobCommit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
    extraProposals: [addBob],
    ratchetTreeExtension: true,
  })
  aliceGroup = addBobCommit.newState

  let bobGroup = await joinGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    welcome: addBobCommit.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })
  expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(aliceGroup.keySchedule.epochAuthenticator)

  const bobOldPub = getOwnLeafNode(bobGroup).hpkePublicKey

  const bobNewSignatureKeys = await generateSignatureKeyPair(impl)

  // Bob creates a leafNode patch to update his signature key extensions, credential and capabilities
  const bobLeafNodePatch = {
    signatureKeyPair: bobNewSignatureKeys,
    extensions: [
      {
        extensionType: defaultExtensionTypes.application_id,
        extensionData: new Uint8Array(42),
      },
    ],
    credential: {
      credentialType: defaultCredentialTypes.basic,
      identity: new TextEncoder().encode("bobby"),
    },
    capabilities: { ...defaultCapabilities(), extensions: [0xf000] },
  }

  const bobUpdate = await createUpdateProposal({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: bobGroup,
    wireAsPublicMessage: publicMessage,
    leafNodePatch: bobLeafNodePatch,
  })
  bobGroup = bobUpdate.newState

  if (bobUpdate.message.wireformat !== preferredWireformat) throw new Error(`Expected ${preferredWireformat} message`)
  expect(fastEqual(bobUpdate.newLeafKeypair.hpkePublicKey, bobOldPub)).toBe(false)

  const bobGroupWithoutUpdatedPrivatePath = {
    ...bobGroup,
  }

  bobGroup = { ...bobGroup, privatePath: updateLeafKey(bobGroup.privatePath, bobUpdate.newLeafKeypair.hpkePrivateKey) }

  // if bob updates his leaf key before someone commits to the proposal, messaging will not work
  const aliceEarlyCommit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
    ratchetTreeExtension: false,
  })
  await expect(async () =>
    processMessageEnsureNoMutation({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      state: bobGroup,
      message: aliceEarlyCommit.commit,
      callback: acceptAll,
    }),
  ).rejects.toThrow(CryptoError)

  const validateCredentialBatch = vi.fn<AuthenticationService["validateCredentialBatch"]>(async () => ({
    kind: "error",
    error: "error",
  }))
  const badAuthService: AuthenticationService = {
    ...unsafeTestingAuthenticationService,
    validateCredentialBatch,
  }

  //if alice doesn't deem bobby a valid successor to bob, the proposal is invalid
  await expect(async () =>
    processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: badAuthService,
      },
      state: aliceGroup,
      message: bobUpdate.message,
    }),
  ).rejects.toThrow(new AuthenticationError("error"))

  expect(validateCredentialBatch).toHaveBeenCalledTimes(1)
  expect(validateCredentialBatch).toHaveBeenCalledWith([
    [
      {
        credential: bobLeafNodePatch.credential,
        signaturePublicKey: bobNewSignatureKeys.publicKey,
        oldCredential: {
          credential: bobCredential,
          signaturePublicKey: bob.publicPackage.leafNode.signaturePublicKey,
        },
      },
    ],
  ])

  const aliceProcessProposal = await processMessageEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    message: bobUpdate.message,
    callback: acceptAll,
  })
  aliceGroup = aliceProcessProposal.newState

  const aliceCommit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
    ratchetTreeExtension: false,
  })
  aliceGroup = aliceCommit.newState
  if (aliceCommit.commit.wireformat !== preferredWireformat) throw new Error(`Expected ${preferredWireformat} message`)

  //processing the message without updating the private key will result in error
  await expect(async () =>
    processMessageEnsureNoMutation({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      state: bobGroupWithoutUpdatedPrivatePath,
      message: aliceCommit.commit,
      callback: acceptAll,
    }),
  ).rejects.toThrow(CryptoError)

  const bobProcessCommit = await processMessageEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: bobGroup,
    message: aliceCommit.commit,
    callback: acceptAll,
  })
  bobGroup = bobProcessCommit.newState

  //messaging should fail when not updating the private signature key
  await expect(async () => testEveryoneCanMessageEveryone([aliceGroup, bobGroup], impl, expect)).rejects.toThrow(
    new CryptoVerificationError("Signature invalid"),
  )

  // bob updates his signature key to the new one
  bobGroup = { ...bobGroup, signaturePrivateKey: bobNewSignatureKeys.signKey }

  const bobLeafAfter = getOwnLeafNode(bobGroup)
  expect(fastEqual(bobLeafAfter.hpkePublicKey, bobUpdate.newLeafKeypair.hpkePublicKey)).toBe(true)
  expect(fastEqual(bobLeafAfter.signaturePublicKey, bobNewSignatureKeys.publicKey)).toBe(true)
  expect(credentialEquals(bobLeafAfter.credential, bobLeafNodePatch.credential)).toBe(true)
  expect(
    fastEqual(
      encode(capabilitiesEncoder, bobLeafAfter.capabilities),
      encode(capabilitiesEncoder, bobLeafNodePatch.capabilities),
    ),
  ).toBe(true)
  expect(
    fastEqual(
      encode(varLenTypeEncoder(extensionEncoder), bobLeafAfter.extensions),
      encode(varLenTypeEncoder(extensionEncoder), bobLeafNodePatch.extensions),
    ),
  ).toBe(true)

  expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(aliceGroup.keySchedule.epochAuthenticator)
  expect(bobGroup.unappliedProposals).toEqual({})
  expect(aliceGroup.unappliedProposals).toEqual({})

  await checkHpkeKeysMatch(aliceGroup, impl, expect)
  await checkHpkeKeysMatch(bobGroup, impl, expect)
  await testEveryoneCanMessageEveryone([aliceGroup, bobGroup], impl, expect)

  //both commit again
  const aliceCommit2 = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    wireAsPublicMessage: publicMessage,
    ratchetTreeExtension: false,
  })
  aliceGroup = aliceCommit2.newState
  if (aliceCommit2.commit.wireformat !== preferredWireformat) throw new Error(`Expected ${preferredWireformat} message`)

  const bobProcessCommit2 = await processMessageEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: bobGroup,
    message: aliceCommit2.commit,
    callback: acceptAll,
  })
  bobGroup = bobProcessCommit2.newState

  expect(bobGroup.keySchedule.epochAuthenticator).toStrictEqual(aliceGroup.keySchedule.epochAuthenticator)
  expect(bobGroup.unappliedProposals).toEqual({})
  expect(aliceGroup.unappliedProposals).toEqual({})

  await checkHpkeKeysMatch(aliceGroup, impl, expect)
  await checkHpkeKeysMatch(bobGroup, impl, expect)
  await testEveryoneCanMessageEveryone([aliceGroup, bobGroup], impl, expect)
}
