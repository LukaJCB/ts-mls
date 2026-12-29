import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup } from "../../src/clientState.js"
import { branchGroup, joinGroupFromBranch } from "../../src/resumption.js"
import { Credential } from "../../src/credential.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { Proposal, ProposalAdd } from "../../src/proposal.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { wireformats } from "../../src/wireformat.js"
import { contentTypes } from "../../src/contentType.js"
import { defaultExtensionTypes } from "../../src/defaultExtensionType.js"
import { pskTypes, resumptionPSKUsages } from "../../src/presharedkey.js"
import {
  createCommitEnsureNoMutation,
  processMessageEnsureNoMutation,
  testEveryoneCanMessageEveryone,
} from "./common.js"

test.concurrent.for(Object.keys(ciphersuites))(`branchGroup honours new options %s`, async (cs, { expect }) => {
  await branchOptionsTest(cs as CiphersuiteName, expect)
})

test.concurrent.for(Object.keys(ciphersuites))(
  `Self-resumption PSK in non-resumption commit %s`,
  async (cs, { expect }) => {
    await selfResumptionPskTest(cs as CiphersuiteName, expect)
  },
)

async function setupTwoMembers(cipherSuite: CiphersuiteName) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })

  let aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId: new TextEncoder().encode("group1"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const addBob: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: bob.publicPackage },
  }
  const addCommit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    extraProposals: [addBob],
    ratchetTreeExtension: true,
  })
  aliceGroup = addCommit.newState
  const bobGroup = await joinGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    welcome: addCommit.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })

  return { impl, alice, aliceCredential, aliceGroup, bob, bobCredential, bobGroup }
}

async function branchOptionsTest(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const { impl, aliceCredential, aliceGroup, bobCredential, bobGroup } = await setupTwoMembers(cipherSuite)

  const aliceNewKeyPackage = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })
  const bobNewKeyPackage = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })
  const extensions = [
    {
      extensionType: defaultExtensionTypes.required_capabilities,
      extensionData: { extensionTypes: [], proposalTypes: [], credentialTypes: [] },
    },
  ]

  const branchCommit = await branchGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    keyPackage: aliceNewKeyPackage.publicPackage,
    privateKeyPackage: aliceNewKeyPackage.privatePackage,
    memberKeyPackages: [bobNewKeyPackage.publicPackage],
    newGroupId: new TextEncoder().encode("branch-group"),
    extensions,
    ratchetTreeExtension: true,
    wireAsPublicMessage: true,
    leafNodePatch: {},
  })

  if (
    branchCommit.commit.wireformat !== wireformats.mls_public_message ||
    branchCommit.commit.publicMessage.content.contentType !== contentTypes.commit
  )
    throw new Error("Expected public commit")
  expect(branchCommit.commit.publicMessage.content.commit.path).toBeDefined()

  const branchedBob = await joinGroupFromBranch({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    oldState: bobGroup,
    welcome: branchCommit.welcome!.welcome,
    keyPackage: bobNewKeyPackage.publicPackage,
    privateKeyPackage: bobNewKeyPackage.privatePackage,
  })

  expect(branchedBob.keySchedule.epochAuthenticator).toStrictEqual(branchCommit.newState.keySchedule.epochAuthenticator)
  expect(branchedBob.groupContext.extensions).toStrictEqual(extensions)
  await testEveryoneCanMessageEveryone([branchCommit.newState, branchedBob], impl, expect)
}

async function selfResumptionPskTest(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const { impl, aliceGroup, bobGroup } = await setupTwoMembers(cipherSuite)

  // Reference the current group's own resumption PSK (epoch=current).
  const pskNonce = impl.rng.randomBytes(impl.kdf.size)
  const pskProposal: Proposal = {
    proposalType: defaultProposalTypes.psk,
    psk: {
      preSharedKeyId: {
        psktype: pskTypes.resumption,
        usage: resumptionPSKUsages.application,
        pskGroupId: aliceGroup.groupContext.groupId,
        pskEpoch: aliceGroup.groupContext.epoch,
        pskNonce,
      },
    },
  }

  const commit = await createCommitEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    extraProposals: [pskProposal],
  })

  if (commit.commit.wireformat !== wireformats.mls_private_message) throw new Error("Expected private message")

  const bobAfter = await processMessageEnsureNoMutation({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: bobGroup,
    message: commit.commit,
  })

  expect(bobAfter.newState.keySchedule.epochAuthenticator).toStrictEqual(commit.newState.keySchedule.epochAuthenticator)
}
