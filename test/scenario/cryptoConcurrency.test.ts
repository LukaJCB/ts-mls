import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { defaultClientConfig } from "../../src/clientConfig.js"
import { createGroup, joinGroup } from "../../src/clientState.js"
import {
  createCommit,
  createGroupInfoWithExternalPubAndRatchetTree,
  joinGroupExternal,
} from "../../src/createCommit.js"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { processMessage } from "../../src/processMessages.js"
import { testEveryoneCanMessageEveryone } from "./common.js"

async function fixture(size: number, limit: number) {
  const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const context = {
    cipherSuite: impl,
    authService: unsafeTestingAuthenticationService,
    clientConfig: { ...defaultClientConfig, maxConcurrentCryptoOperations: limit },
  }
  const members = []
  for (let i = 0; i < size; i++) {
    members.push(
      await generateKeyPackage({
        cipherSuite: impl,
        credential: { credentialType: defaultCredentialTypes.basic, identity: new Uint8Array([i]) },
      }),
    )
  }
  const state = await createGroup({
    context,
    groupId: new Uint8Array([size]),
    keyPackage: members[0]!.publicPackage,
    privateKeyPackage: members[0]!.privatePackage,
  })
  const proposals = members.slice(1).map(({ publicPackage }) => ({
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: publicPackage },
  }))
  return { impl, context, members, state, proposals }
}

test.each([1, 3])("all recipients join from the same Welcome (limit: %i)", async (limit) => {
  const group = await fixture(5, limit)
  const added = await createCommit({ context: group.context, state: group.state, extraProposals: group.proposals })
  const states = [added.newState]
  expect(added.welcome!.welcome.secrets).toHaveLength(group.proposals.length)
  for (const member of group.members.slice(1)) {
    const joined = await joinGroup({
      context: group.context,
      welcome: added.welcome!.welcome,
      keyPackage: member.publicPackage,
      privateKeys: member.privatePackage,
      ratchetTree: added.newState.ratchetTree,
    })
    expect(joined.keySchedule.epochAuthenticator).toStrictEqual(added.newState.keySchedule.epochAuthenticator)
    states.push(joined)
  }
  await testEveryoneCanMessageEveryone(states, group.impl, expect)
})

test.each([1, 3])("members apply an update and can message each other (limit: %i)", async (limit) => {
  const group = await fixture(8, limit)
  const added = await createCommit({ context: group.context, state: group.state, extraProposals: group.proposals })
  const receiver = await joinGroup({
    context: group.context,
    welcome: added.welcome!.welcome,
    keyPackage: group.members[1]!.publicPackage,
    privateKeys: group.members[1]!.privatePackage,
    ratchetTree: added.newState.ratchetTree,
  })
  const update = await createCommit({ context: group.context, state: added.newState })
  const processed = await processMessage({ context: group.context, state: receiver, message: update.commit })
  expect(processed.newState.keySchedule.epochAuthenticator).toStrictEqual(
    update.newState.keySchedule.epochAuthenticator,
  )
  await testEveryoneCanMessageEveryone([update.newState, processed.newState], group.impl, expect)
})

test.each([1, 3])("an external member joins and can exchange messages (limit: %i)", async (limit) => {
  const group = await fixture(8, limit)
  const added = await createCommit({ context: group.context, state: group.state, extraProposals: group.proposals })
  const joining = await generateKeyPackage({
    cipherSuite: group.impl,
    credential: { credentialType: defaultCredentialTypes.basic, identity: new Uint8Array([8]) },
  })
  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(added.newState, [], group.impl)
  const joined = await joinGroupExternal({
    context: group.context,
    groupInfo,
    keyPackage: joining.publicPackage,
    privateKeys: joining.privatePackage,
    resync: false,
  })
  const processed = await processMessage({ context: group.context, state: added.newState, message: joined.commit })
  expect(processed.newState.keySchedule.epochAuthenticator).toStrictEqual(
    joined.newState.keySchedule.epochAuthenticator,
  )
  await testEveryoneCanMessageEveryone([joined.newState, processed.newState], group.impl, expect)
})

test("update-path encryption respects one limit across all path levels", async () => {
  const limit = 2
  const group = await fixture(8, limit)
  const added = await createCommit({ context: group.context, state: group.state, extraProposals: group.proposals })
  let active = 0
  let peak = 0
  const cipherSuite: CiphersuiteImpl = {
    ...group.impl,
    hpke: {
      ...group.impl.hpke,
      async seal(...args) {
        active++
        peak = Math.max(peak, active)
        try {
          return await group.impl.hpke.seal(...args)
        } finally {
          active--
        }
      },
    },
  }
  // With only KeyPackage leaves, this commit encrypts recipients on several path levels.
  await createCommit({ context: { ...group.context, cipherSuite }, state: added.newState })
  expect(peak).toBeGreaterThan(0)
  expect(peak).toBeLessThanOrEqual(limit)
  expect(active).toBe(0)
})
