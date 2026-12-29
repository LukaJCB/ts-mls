import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup } from "../../src/clientState.js"
import { createApplicationMessage, createProposal } from "../../src/createMessage.js"
import { Credential } from "../../src/credential.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ProposalAdd } from "../../src/proposal.js"
import {
  createCommitEnsureNoMutation,
  processMessageEnsureNoMutation,
  shuffledIndices,
  testEveryoneCanMessageEveryone,
} from "./common.js"

import { defaultKeyRetentionConfig } from "../../src/keyRetentionConfig.js"
import { ClientState } from "../../src/clientState.js"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { KeyRetentionConfig } from "../../src/keyRetentionConfig.js"
import { ValidationError } from "../../src/mlsError.js"
import { defaultClientConfig, type ClientConfig } from "../../src/clientConfig.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { wireformats } from "../../src/wireformat.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { MlsFramedMessage } from "../../src/message.js"
import { zeroOutUint8Array } from "../../src/util/byteArray.js"

describe("Out of order message processing by epoch", () => {
  test.concurrent.for(Object.keys(ciphersuites))(`Out of order epoch %s`, async (cs, { expect }) => {
    await epochOutOfOrder(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(Object.keys(ciphersuites))(`Out of order epoch random %s`, async (cs, { expect }) => {
    await epochOutOfOrderRandom(cs as CiphersuiteName, defaultKeyRetentionConfig.retainKeysForEpochs, expect)
  })

  test.concurrent.for(Object.keys(ciphersuites))(
    `Out of order epoch limit reached fails %s`,
    async (cs, { expect }) => {
      await epochOutOfOrderLimitFails(cs as CiphersuiteName, 3, expect)
    },
  )

  test.each([false, true])(
    "retains delayed messages after zeroing consumed commit buffers (public commit: %s)",
    async (wireAsPublicMessage) => {
      const { aliceGroup, bobGroup, impl, clientConfig } = await setupTestParticipants(
        "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
      )
      const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig }
      const plaintext = new TextEncoder().encode("Delayed message from the previous epoch")
      const delayedMessage = await createApplicationMessage({ context, state: bobGroup, message: plaintext })

      // Alice's leaf has not been derived yet, so protecting her private commit consumes the shared root.
      const commit = await createCommitEnsureNoMutation({ context, state: aliceGroup, wireAsPublicMessage })
      commit.consumed.forEach(zeroOutUint8Array)

      const received = await processMessageEnsureNoMutation({
        context,
        state: commit.newState,
        message: delayedMessage.message,
      })
      if (received.kind !== "applicationMessage") throw new Error("Expected application message")
      expect(received.message).toStrictEqual(plaintext)
      expect(received.newState.groupContext.epoch).toBe(commit.newState.groupContext.epoch)
      received.consumed.forEach(zeroOutUint8Array)

      const bobAfterCommit = await processMessageEnsureNoMutation({
        context,
        state: delayedMessage.newState,
        message: commit.commit,
      })
      bobAfterCommit.consumed.forEach(zeroOutUint8Array)
      await testEveryoneCanMessageEveryone([received.newState, bobAfterCommit.newState], impl, expect)
    },
  )

  test("retainKeysForEpochs = 0 discards all historical epochs", async () => {
    const { aliceGroup, bobGroup, impl, clientConfig } = await setupTestParticipants(
      "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
      { ...defaultKeyRetentionConfig, retainKeysForEpochs: 0 },
    )
    expect(aliceGroup.historicalReceiverData.size).toBe(0)

    const context = {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig: {
        ...clientConfig,
        keyRetentionConfig: { ...clientConfig.keyRetentionConfig, retainKeysForEpochs: 0 },
      },
    }
    const delayedMessage = await createApplicationMessage({
      context,
      state: aliceGroup,
      message: new TextEncoder().encode("Message from the previous epoch"),
    })
    const commit = await createCommitEnsureNoMutation({ context, state: bobGroup })
    commit.consumed.forEach(zeroOutUint8Array)
    const processedCommit = await processMessageEnsureNoMutation({
      context,
      state: delayedMessage.newState,
      message: commit.commit,
    })
    processedCommit.consumed.forEach(zeroOutUint8Array)

    expect(commit.newState.historicalReceiverData.size).toBe(0)
    expect(processedCommit.newState.historicalReceiverData.size).toBe(0)
    await expect(
      processMessageEnsureNoMutation({
        context,
        state: commit.newState,
        message: delayedMessage.message,
      }),
    ).rejects.toThrow(new ValidationError("Cannot process message, epoch too old"))

    await testEveryoneCanMessageEveryone([processedCommit.newState, commit.newState], impl, expect)
  })
})

type TestParticipants = {
  aliceGroup: ClientState
  bobGroup: ClientState
  impl: CiphersuiteImpl
  clientConfig: ClientConfig
}

async function setupTestParticipants(
  cipherSuite: CiphersuiteName,
  retainConfig?: KeyRetentionConfig,
): Promise<TestParticipants> {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const clientConfig: ClientConfig = {
    ...defaultClientConfig,
    keyRetentionConfig: retainConfig ?? defaultKeyRetentionConfig,
  }

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({
    credential: aliceCredential,
    cipherSuite: impl,
  })

  const groupId = new TextEncoder().encode("group1")

  // group starts at epoch 0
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
    credential: bobCredential,
    cipherSuite: impl,
  })

  const addBobProposal: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  // alice adds bob and initiates epoch 1
  const addBobCommitResult = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: aliceGroup,
    extraProposals: [addBobProposal],
    ratchetTreeExtension: true,
  })
  aliceGroup = addBobCommitResult.newState

  // bob joins at epoch 1
  const bobGroup = await joinGroup({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    welcome: addBobCommitResult.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })

  return { aliceGroup, bobGroup, impl, clientConfig }
}

async function epochOutOfOrder(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const {
    aliceGroup: initialAliceGroup,
    bobGroup: initialBobGroup,
    impl,
    clientConfig,
  } = await setupTestParticipants(cipherSuite)

  let aliceGroup = initialAliceGroup
  let bobGroup = initialBobGroup

  const firstMessage = new TextEncoder().encode("Hello bob!")
  const secondMessage = new TextEncoder().encode("How are ya?")
  const thirdMessage = new TextEncoder().encode("Have you heard the news?")

  // alice sends the first message in epoch 1
  const aliceCreateFirstMessageResult = await createApplicationMessage({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig },
    state: aliceGroup,
    message: firstMessage,
  })
  aliceGroup = aliceCreateFirstMessageResult.newState

  // alice sends a proposal message in epoch 1
  const aliceCreateFirstProposalResult = await createProposal({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig },
    state: aliceGroup,
    wireAsPublicMessage: false,
    proposal: { proposalType: 1000, proposalData: new Uint8Array() },
  })
  aliceGroup = aliceCreateFirstProposalResult.newState

  // bob creates an empty commit and goes to epoch 2
  const emptyCommitResult1 = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: bobGroup,
  })
  bobGroup = emptyCommitResult1.newState

  if (emptyCommitResult1.commit.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  // alice processes the empty commit and goes to epoch 2
  const aliceProcessFirstCommitResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: aliceGroup,
    message: emptyCommitResult1.commit,
  })
  aliceGroup = aliceProcessFirstCommitResult.newState

  // alice sends the 2nd message in epoch 2
  const aliceCreateSecondMessageResult = await createApplicationMessage({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig },
    state: aliceGroup,
    message: secondMessage,
  })
  aliceGroup = aliceCreateSecondMessageResult.newState

  // bob creates an empty commit and goes to epoch 3
  const emptyCommitResult2 = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: bobGroup,
  })
  bobGroup = emptyCommitResult2.newState

  if (emptyCommitResult2.commit.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  // alice processes the empty commit and goes to epoch 3
  const aliceProcessSecondCommitResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: aliceGroup,
    message: emptyCommitResult2.commit,
  })
  aliceGroup = aliceProcessSecondCommitResult.newState

  // alice sends the 3rd message in epoch 3
  const aliceCreateThirdMessageResult = await createApplicationMessage({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig },
    state: aliceGroup,
    message: thirdMessage,
  })
  aliceGroup = aliceCreateThirdMessageResult.newState

  // bob creates an empty commit and goes to epoch 4
  const emptyCommitResult3 = await createCommitEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: bobGroup,
  })
  bobGroup = emptyCommitResult3.newState

  if (emptyCommitResult3.commit.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  // alice processes the empty commit and goes to epoch 4
  const aliceProcessThirdCommitResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: aliceGroup,
    message: emptyCommitResult3.commit,
  })
  aliceGroup = aliceProcessThirdCommitResult.newState

  // bob receives 3rd message first
  const bobProcessThirdMessageResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: bobGroup,
    message: aliceCreateThirdMessageResult.message,
  })
  bobGroup = bobProcessThirdMessageResult.newState

  // then bob receives the first message
  const bobProcessFirstMessageResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: bobGroup,
    message: aliceCreateFirstMessageResult.message,
  })
  bobGroup = bobProcessFirstMessageResult.newState

  // bob receives 2nd message last
  const bobProcessSecondMessageResult = await processMessageEnsureNoMutation({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
      clientConfig,
    },
    state: bobGroup,
    message: aliceCreateSecondMessageResult.message,
  })
  bobGroup = bobProcessSecondMessageResult.newState

  //bob won't be able to receive the proposal from an older epoch

  if (aliceCreateFirstProposalResult.message.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  await expect(
    processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: bobGroup,
      message: aliceCreateFirstProposalResult.message,
    }),
  ).rejects.toThrow(ValidationError)

  await testEveryoneCanMessageEveryone([aliceGroup, bobGroup], impl, expect)
}

async function epochOutOfOrderRandom(cipherSuite: CiphersuiteName, totalMessages: number, expect: ExpectStatic) {
  const {
    aliceGroup: initialAliceGroup,
    bobGroup: initialBobGroup,
    impl,
    clientConfig,
  } = await setupTestParticipants(cipherSuite)

  let aliceGroup = initialAliceGroup
  let bobGroup = initialBobGroup

  const message = new TextEncoder().encode("Hi!")

  const messages: MlsFramedMessage[] = []
  for (let i = 0; i < totalMessages; i++) {
    const createMessageResult = await createApplicationMessage({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig },
      state: aliceGroup,
      message,
    })
    // alice sends the first message in current epoch
    aliceGroup = createMessageResult.newState

    // bob creates an empty commit and goes to next epoch
    const emptyCommitResult = await createCommitEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: bobGroup,
    })
    bobGroup = emptyCommitResult.newState

    if (emptyCommitResult.commit.wireformat !== wireformats.mls_private_message)
      throw new Error("Expected private message")

    // alice processes the empty commit and goes to next epoch
    const aliceProcessCommitResult = await processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: aliceGroup,
      message: emptyCommitResult.commit,
    })
    aliceGroup = aliceProcessCommitResult.newState
    messages.push(createMessageResult.message)
  }

  const shuffledMessages = shuffledIndices(messages).map((i) => messages[i]!)

  for (const msg of shuffledMessages) {
    const bobProcessMessageResult = await processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: bobGroup,
      message: msg,
    })
    bobGroup = bobProcessMessageResult.newState
  }

  await testEveryoneCanMessageEveryone([aliceGroup, bobGroup], impl, expect)
}

async function epochOutOfOrderLimitFails(cipherSuite: CiphersuiteName, totalMessages: number, expect: ExpectStatic) {
  const retainConfig = { ...defaultKeyRetentionConfig, retainKeysForEpochs: totalMessages - 1 }
  const {
    aliceGroup: initialAliceGroup,
    bobGroup: initialBobGroup,
    impl,
    clientConfig,
  } = await setupTestParticipants(cipherSuite, retainConfig)

  let aliceGroup = initialAliceGroup
  let bobGroup = initialBobGroup

  const message = new TextEncoder().encode("Hi!")

  const messages: MlsFramedMessage[] = []
  for (let i = 0; i < totalMessages; i++) {
    const createMessageResult = await createApplicationMessage({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig },
      state: aliceGroup,
      message,
    })
    // alice sends the first message in current epoch
    aliceGroup = createMessageResult.newState

    // bob creates an empty commit and goes to next epoch
    const emptyCommitResult = await createCommitEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: bobGroup,
    })
    bobGroup = emptyCommitResult.newState

    if (emptyCommitResult.commit.wireformat !== wireformats.mls_private_message)
      throw new Error("Expected private message")

    // alice processes the empty commit and goes to next epoch
    const aliceProcessCommitResult = await processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: aliceGroup,
      message: emptyCommitResult.commit,
    })
    aliceGroup = aliceProcessCommitResult.newState
    messages.push(createMessageResult.message)
  }

  //process last message
  await expect(
    processMessageEnsureNoMutation({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
        clientConfig,
      },
      state: bobGroup,
      message: messages.at(0)!,
    }),
  ).rejects.toThrow(ValidationError)
}
