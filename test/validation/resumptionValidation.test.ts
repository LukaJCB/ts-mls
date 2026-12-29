import type { ExpectStatic } from "vitest"
import { ClientState, createGroup, joinGroup } from "../../src/clientState.js"
import { createCommit, createCommitInternal } from "../../src/createCommit.js"
import { joinGroupFromBranch, joinGroupFromReinit, reinitCreateNewGroup, reinitGroup } from "../../src/resumption.js"
import { Credential } from "../../src/credential.js"
import { CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage, makeKeyPackageRef } from "../../src/keyPackage.js"
import { ProposalAdd, ProposalPSK } from "../../src/proposal.js"

import { processMessage } from "../../src/processMessages.js"
import { acceptAll } from "../../src/incomingMessageAction.js"

import { ProtocolVersionValue } from "../../src/protocolVersion.js"
import { ValidationError } from "../../src/mlsError.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { wireformats } from "../../src/wireformat.js"
import { makeCustomExtension } from "../../src/extension.js"
import { unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { decryptGroupSecrets } from "../../src/welcome.js"
import { PskId, pskTypes, resumptionPSKUsages } from "../../src/presharedkey.js"

test.concurrent.for(Object.keys(ciphersuites))(`Reinit Validation %s`, async (cs, { expect }) => {
  await reinitValidation(cs as CiphersuiteName, expect)
})

test.concurrent.for(
  (["branch", "reinit"] as const).flatMap((usage) => [
    { usage, pskKind: "missing", pskUsage: undefined, error: "Missing required resumption PSK" },
    {
      usage,
      pskKind: "application",
      pskUsage: resumptionPSKUsages.application,
      error: "Resumption PSK usage mismatch",
    },
    {
      usage,
      pskKind: "other operation",
      pskUsage: usage === "branch" ? resumptionPSKUsages.reinit : resumptionPSKUsages.branch,
      error: "Resumption PSK usage mismatch",
    },
  ]),
)("$usage join rejects a Welcome with $pskKind resumption PSK", async ({ usage, pskUsage, error }, { expect }) => {
  const cipherSuite = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"
  const impl = await getCiphersuiteImpl(cipherSuite)
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const alice = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })
  const bob = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })
  const oldGroup = await createGroup({
    context,
    groupId: new TextEncoder().encode("old-group"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })
  const addBob = await createCommit({
    context,
    state: oldGroup,
    extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
    ratchetTreeExtension: true,
  })
  const oldState = await joinGroup({
    context,
    welcome: addBob.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })

  const newGroupId = new TextEncoder().encode("new-group")
  const priorState =
    usage === "reinit"
      ? (await reinitGroup({ context, state: oldState, groupId: newGroupId, version: "mls10", cipherSuite })).newState
      : oldState
  expect(priorState.groupActiveState.kind).toBe(usage === "reinit" ? "suspendedPendingReinit" : "active")

  const newAlice = await generateKeyPackage({ credential: aliceCredential, cipherSuite: impl })
  const newBob = await generateKeyPackage({ credential: bobCredential, cipherSuite: impl })
  // Match the intended membership and parameters, but omit the PSK or use the wrong usage.
  const newGroup = await createGroup({
    context,
    groupId: newGroupId,
    keyPackage: newAlice.publicPackage,
    privateKeyPackage: newAlice.privatePackage,
  })
  const psks: PskId[] =
    pskUsage === undefined
      ? []
      : [
          {
            psktype: pskTypes.resumption,
            usage: pskUsage,
            pskGroupId: priorState.groupContext.groupId,
            pskEpoch: priorState.groupContext.epoch,
            pskNonce: impl.rng.randomBytes(impl.kdf.size),
          },
        ]
  const addNewBob = await createCommitInternal({
    context,
    state: newGroup,
    resumingFromState: priorState,
    extraProposals: [
      { proposalType: defaultProposalTypes.add, add: { keyPackage: newBob.publicPackage } },
      ...psks.map((preSharedKeyId): ProposalPSK => ({
        proposalType: defaultProposalTypes.psk,
        psk: { preSharedKeyId },
      })),
    ],
    ratchetTreeExtension: true,
  })
  const welcome = addNewBob.welcome!.welcome
  const groupSecrets = await decryptGroupSecrets(
    await impl.hpke.importPrivateKey(newBob.privatePackage.initPrivateKey),
    await makeKeyPackageRef(newBob.publicPackage, impl.hash),
    welcome,
    impl.hpke,
  )
  expect(groupSecrets?.psks).toStrictEqual(psks)

  if (pskUsage === undefined) {
    // The PSK-free Welcome remains valid for an ordinary join.
    const ordinaryJoin = await joinGroup({
      context,
      welcome,
      keyPackage: newBob.publicPackage,
      privateKeys: newBob.privatePackage,
    })
    expect(ordinaryJoin.keySchedule.epochAuthenticator).toStrictEqual(addNewBob.newState.keySchedule.epochAuthenticator)
  }

  const params = {
    context,
    welcome,
    keyPackage: newBob.publicPackage,
    privateKeyPackage: newBob.privatePackage,
  }
  await expect(
    usage === "branch"
      ? joinGroupFromBranch({ ...params, oldState: priorState })
      : joinGroupFromReinit({ ...params, suspendedState: priorState }),
  ).rejects.toThrow(new ValidationError(error))
})

async function reinitValidation(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateKeyPackage({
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
    credential: bobCredential,
    cipherSuite: impl,
  })

  const addBobProposal: ProposalAdd = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const commitResult = await createCommit({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: aliceGroup,
    extraProposals: [addBobProposal],
  })

  aliceGroup = commitResult.newState

  let bobGroup = await joinGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    welcome: commitResult.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  const bobCommitResult = await createCommit({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: bobGroup,
  })

  bobGroup = bobCommitResult.newState

  if (bobCommitResult.commit.wireformat !== wireformats.mls_private_message) throw new Error("Expected private message")

  const processBobCommitResult = await processMessage({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: aliceGroup,
    message: bobCommitResult.commit,
    callback: acceptAll,
  })

  aliceGroup = processBobCommitResult.newState

  const bobNewKeyPackage = await generateKeyPackage({
    credential: bobCredential,
    cipherSuite: impl,
  })

  const aliceNewKeyPackage = await generateKeyPackage({
    credential: aliceCredential,
    cipherSuite: impl,
  })

  const newGroupId = new TextEncoder().encode("new-group1")

  const reinitCommitResult = await reinitGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    groupId: newGroupId,
    version: "mls10",
    cipherSuite,
  })

  aliceGroup = reinitCommitResult.newState

  if (reinitCommitResult.commit.wireformat !== wireformats.mls_private_message)
    throw new Error("Expected private message")

  const processReinitResult = await processMessage({
    context: {
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    state: bobGroup,
    message: reinitCommitResult.commit,
    callback: acceptAll,
  })

  bobGroup = processReinitResult.newState

  expect(bobGroup.groupActiveState.kind).toBe("suspendedPendingReinit")
  expect(aliceGroup.groupActiveState.kind).toBe("suspendedPendingReinit")

  const resumeGroupResult = await reinitCreateNewGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    state: aliceGroup,
    keyPackage: aliceNewKeyPackage.publicPackage,
    privateKeyPackage: aliceNewKeyPackage.privatePackage,
    memberKeyPackages: [bobNewKeyPackage.publicPackage],
    groupId: newGroupId,
    cipherSuite,
  })

  aliceGroup = resumeGroupResult.newState

  const reinit =
    bobGroup.groupActiveState.kind === "suspendedPendingReinit" ? bobGroup.groupActiveState.reinit : undefined

  const bobGroupIdChanged: ClientState = {
    ...bobGroup,
    groupActiveState: {
      kind: "suspendedPendingReinit",
      reinit: { ...reinit!, groupId: new TextEncoder().encode("group-bad") },
    },
  }

  await expect(
    joinGroupFromReinit({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      suspendedState: bobGroupIdChanged,
      welcome: resumeGroupResult.welcome!.welcome,
      keyPackage: bobNewKeyPackage.publicPackage,
      privateKeyPackage: bobNewKeyPackage.privatePackage,
      ratchetTree: aliceGroup.ratchetTree,
    }),
  ).rejects.toThrow(ValidationError)

  const bobVersionChanged: ClientState = {
    ...bobGroup,
    groupActiveState: {
      kind: "suspendedPendingReinit",
      reinit: { ...reinit!, version: 0xffff as ProtocolVersionValue },
    },
  }

  await expect(
    joinGroupFromReinit({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      suspendedState: bobVersionChanged,
      welcome: resumeGroupResult.welcome!.welcome,
      keyPackage: bobNewKeyPackage.publicPackage,
      privateKeyPackage: bobNewKeyPackage.privatePackage,
      ratchetTree: aliceGroup.ratchetTree,
    }),
  ).rejects.toThrow(ValidationError)

  const bobExtensionsChanged: ClientState = {
    ...bobGroup,
    groupActiveState: {
      kind: "suspendedPendingReinit",
      reinit: {
        ...reinit!,
        extensions: [makeCustomExtension({ extensionType: 17, extensionData: new Uint8Array([1]) })],
      },
    },
  }

  await expect(
    joinGroupFromReinit({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      suspendedState: bobExtensionsChanged,
      welcome: resumeGroupResult.welcome!.welcome,
      keyPackage: bobNewKeyPackage.publicPackage,
      privateKeyPackage: bobNewKeyPackage.privatePackage,
      ratchetTree: aliceGroup.ratchetTree,
    }),
  ).rejects.toThrow(ValidationError)
}
