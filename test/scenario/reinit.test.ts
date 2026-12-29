import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup } from "../../src/clientState.js"
import { joinGroupFromReinit, reinitCreateNewGroup, reinitGroup } from "../../src/resumption.js"
import type { CryptoProvider } from "../../src/crypto/provider.js"
import { defaultCapabilities } from "../../src/defaultCapabilities.js"
import { Credential } from "../../src/credential.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ProposalAdd } from "../../src/proposal.js"
import { checkHpkeKeysMatch } from "../crypto/keyMatch.js"
import {
  createCommitEnsureNoMutation,
  getRandomElement,
  processMessageEnsureNoMutation,
  testEveryoneCanMessageEveryone,
} from "./common.js"

import { UsageError } from "../../src/mlsError.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { wireformats } from "../../src/wireformat.js"
import { contentTypes } from "../../src/contentType.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
test.concurrent.for(Object.keys(ciphersuites))(`Reinit %s`, async (cs, { expect }) => {
  await reinit(cs as CiphersuiteName, expect)
})

test("Reinit into a custom suite by numeric ID", async () => {
  const id = 0xff01
  const base = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const provider: CryptoProvider = {
    async getCiphersuiteImpl(requestedId) {
      expect(requestedId).toBe(id)
      return { ...base, id }
    },
  }
  await reinit("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", expect, id, provider)
})

test.each([0, -1, 1.5, 0x10001, NaN])("rejects invalid ciphersuite ID %s", async (id) => {
  await expect(reinit("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519", expect, id)).rejects.toThrow(
    "Invalid ciphersuite ID",
  )
})

async function reinit(
  cipherSuite: CiphersuiteName,
  expect: ExpectStatic,
  newCiphersuite: CiphersuiteName | number = getRandomElement(Object.keys(ciphersuites)) as CiphersuiteName,
  provider?: CryptoProvider,
) {
  const capabilities = defaultCapabilities()
  if (provider && typeof newCiphersuite === "number") capabilities.ciphersuites.push(newCiphersuite)
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({
    capabilities,
    credential: aliceCredential,
    cipherSuite: impl,
  })

  const groupId = new TextEncoder().encode("group1")

  let aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateKeyPackage({
    capabilities,
    credential: bobCredential,
    cipherSuite: impl,
  })

  const addBobProposal: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const commitResult = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: aliceGroup,
    extraProposals: [addBobProposal],
  })

  aliceGroup = commitResult.newState

  let bobGroup = await joinGroup({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    welcome: commitResult.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  const newGroupId = new TextEncoder().encode("new-group1")

  const reinitCommitResult = await reinitGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    groupId: newGroupId,
    version: "mls10",
    cipherSuite: newCiphersuite,
  })

  aliceGroup = reinitCommitResult.newState

  if (reinitCommitResult.commit.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  const processReinitResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: bobGroup,
    message: reinitCommitResult.commit,
  })

  bobGroup = processReinitResult.newState

  expect(bobGroup.groupActiveState.kind).toBe("suspendedPendingReinit")
  expect(aliceGroup.groupActiveState.kind).toBe("suspendedPendingReinit")

  //creating a message will fail now
  await expect(
    createCommitEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
      },
      state: aliceGroup,
    }),
  ).rejects.toThrow(UsageError)

  const newImpl =
    typeof newCiphersuite === "number"
      ? await provider!.getCiphersuiteImpl(newCiphersuite)
      : await getCiphersuiteImpl(newCiphersuite)

  const bobNewKeyPackage = await generateKeyPackage({
    capabilities,
    credential: bobCredential,
    cipherSuite: newImpl,
  })

  const aliceNewKeyPackage = await generateKeyPackage({
    capabilities,
    credential: aliceCredential,
    cipherSuite: newImpl,
  })

  const resumeGroupResult = await reinitCreateNewGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    keyPackage: aliceNewKeyPackage.publicPackage,
    privateKeyPackage: aliceNewKeyPackage.privatePackage,
    memberKeyPackages: [bobNewKeyPackage.publicPackage],
    groupId: newGroupId,
    cipherSuite: newCiphersuite,
    provider,
    wireAsPublicMessage: true,
    leafNodePatch: {},
  })

  if (
    resumeGroupResult.commit.wireformat !== wireformats.mls_public_message ||
    resumeGroupResult.commit.publicMessage.content.contentType !== contentTypes.commit
  )
    throw new Error("Expected public commit")
  expect(resumeGroupResult.commit.publicMessage.content.commit.path).toBeDefined()
  aliceGroup = resumeGroupResult.newState

  bobGroup = await joinGroupFromReinit({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    provider,
    suspendedState: bobGroup,
    welcome: resumeGroupResult.welcome!.welcome,
    keyPackage: bobNewKeyPackage.publicPackage,
    privateKeyPackage: bobNewKeyPackage.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  expect(bobGroup.groupContext.cipherSuite).toBe(newImpl.id)
  await testEveryoneCanMessageEveryone([aliceGroup, bobGroup], newImpl, expect)
  await checkHpkeKeysMatch(aliceGroup, newImpl, expect)
  await checkHpkeKeysMatch(bobGroup, newImpl, expect)
}
