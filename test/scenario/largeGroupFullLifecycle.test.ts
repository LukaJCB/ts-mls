import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup, ClientState } from "../../src/clientState.js"
import { CiphersuiteName, ciphersuites, CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage, KeyPackage, PrivateKeyPackage } from "../../src/keyPackage.js"
import { Credential } from "../../src/credential.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { ProposalAdd, ProposalRemove } from "../../src/proposal.js"
import {
  createCommitEnsureNoMutation,
  processMessageEnsureNoMutation,
  shuffledIndices,
  testEveryoneCanMessageEveryone,
} from "./common.js"

import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { wireformats } from "../../src/wireformat.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"

function randomInt(maxExclusive: number): number {
  return Math.floor(Math.random() * maxExclusive)
}

test.concurrent.for(Object.keys(ciphersuites))(
  "Large Group, Full Lifecycle %s",
  { timeout: 160000 },
  async (cs, { expect }) => {
    await largeGroupFullLifecycle(cs as CiphersuiteName, 5, 8, expect)
  },
)

type MemberState = { id: string; state: ClientState; public: KeyPackage; private: PrivateKeyPackage }

async function largeGroupFullLifecycle(
  cipherSuite: CiphersuiteName,
  initialSize: number,
  targetSize: number,
  expect: ExpectStatic,
) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const groupId = new TextEncoder().encode("dynamic-group")

  const makeCredential = (name: string): Credential => ({
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode(name),
  })

  const memberStates: MemberState[] = []

  const initialCreatorName = "member-0"
  const creatorCred = makeCredential(initialCreatorName)
  const creatorKP = await generateKeyPackage({
    credential: creatorCred,
    cipherSuite: impl,
  })
  const creatorGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId,
    keyPackage: creatorKP.publicPackage,
    privateKeyPackage: creatorKP.privatePackage,
  })

  memberStates.push({
    id: initialCreatorName,
    state: creatorGroup,
    public: creatorKP.publicPackage,
    private: creatorKP.privatePackage,
  })

  // Add first M members
  for (let i = 1; i < initialSize; i++) {
    await addMember(memberStates, i, impl, expect)
  }

  for (const index of shuffledIndices(memberStates)) {
    await update(memberStates, index, impl, expect)
  }

  // Until group size is N
  for (let i = memberStates.length; i < targetSize; i++) {
    const adderIndex = randomInt(memberStates.length)
    await addMember(memberStates, i, impl, expect, adderIndex)
  }

  await testEveryoneCanMessageEveryone(
    memberStates.map((ms) => ms.state),
    impl,
    expect,
  )

  const shuffled = shuffledIndices(memberStates)
  for (const index of shuffled) {
    await update(memberStates, index, impl, expect)
  }

  await testEveryoneCanMessageEveryone(
    memberStates.map((ms) => ms.state),
    impl,
    expect,
  )

  // While group size > 1, randomly remove someone
  while (memberStates.length > 1) {
    const removerIndex = randomInt(memberStates.length)
    let removedIndex = randomInt(memberStates.length)
    while (removedIndex === removerIndex) {
      removedIndex = randomInt(memberStates.length)
    }

    const remover = memberStates[removerIndex]!
    const removed = memberStates[removedIndex]!

    const removeProposal: ProposalRemove = {
      proposalType: defaultProposalTypes.remove,
      remove: {
        removed: removed.state.privatePath.leafIndex,
      },
    }

    const commitResult = await createCommitEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
      },
      state: remover.state,
      extraProposals: [removeProposal],
    })

    if (commitResult.commit.wireformat !== wireformats.mls_private_message) throw new Error("Expected private message")
    remover.state = commitResult.newState

    // Apply the commit to all members (except removed and remover)
    for (let i = 0; i < memberStates.length; i++) {
      if (i === removerIndex) continue
      const m = memberStates[i]!
      const result = await processMessageEnsureNoMutation({
        context: {
          cipherSuite: impl,
          authService: unsafeTestingAuthenticationService,
        },
        state: m.state,
        message: commitResult.commit,
      })
      m.state = result.newState
    }

    // Remove the member from the group
    memberStates.splice(removedIndex, 1)

    await testEveryoneCanMessageEveryone(
      memberStates.map((ms) => ms.state),
      impl,
      expect,
    )
  }
}

async function addMember(
  memberStates: MemberState[],
  index: number,
  impl: CiphersuiteImpl,
  expect: ExpectStatic,
  adderIndex = 0,
) {
  const newName = `member-${index}`
  const newCred = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode(newName),
  }
  const newKP = await generateKeyPackage({
    credential: newCred,
    cipherSuite: impl,
  })

  const adder = memberStates[adderIndex]!

  const addProposal: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: newKP.publicPackage },
  }

  const commitResult = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: adder.state,
    extraProposals: [addProposal],
  })

  if (commitResult.commit.wireformat !== wireformats.mls_private_message) throw new Error("Expected private message")

  adder.state = commitResult.newState

  const newState = await joinGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    welcome: commitResult.welcome!.welcome,
    keyPackage: newKP.publicPackage,
    privateKeys: newKP.privatePackage,
    ratchetTree: adder.state.ratchetTree,
  })

  // Update all existing members (excluding adder)
  for (let i = 0; i < memberStates.length; i++) {
    if (i === adderIndex) continue
    const m = memberStates[i]!
    const result = await processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
      },
      state: m.state,
      message: commitResult.commit,
    })
    expect(result.senderLeafIndex).toStrictEqual(adderIndex)

    m.state = result.newState
  }

  // Add new member
  memberStates.push({ id: newName, state: newState, public: newKP.publicPackage, private: newKP.privatePackage })
}

async function update(memberStates: MemberState[], updateIndex: number, impl: CiphersuiteImpl, expect: ExpectStatic) {
  const updater = memberStates[updateIndex]!

  const emptyCommitResult = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: updater.state,
  })

  updater.state = emptyCommitResult.newState

  if (emptyCommitResult.commit.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  // Update all existing members (including adder)
  for (let i = 0; i < memberStates.length; i++) {
    if (i === updateIndex) continue
    const m = memberStates[i]!
    const result = await processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
      },
      state: m.state,
      message: emptyCommitResult.commit,
    })
    expect(result.senderLeafIndex).toStrictEqual(updateIndex)

    m.state = result.newState
  }
}
