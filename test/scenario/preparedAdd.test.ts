import {
  type AuthenticationService,
  type Credential,
  bytesToBase64,
  createCommit,
  createGroup,
  defaultCredentialTypes,
  defaultProposalTypes,
  generateKeyPackage,
  getCiphersuiteImpl,
  joinGroup,
  prepareAdd,
  UsageError,
} from "../../src/index.js"

function approval(credential: Credential, signaturePublicKey: Uint8Array): string {
  if (!("identity" in credential)) throw new Error("Expected a Basic credential")
  return `${bytesToBase64(credential.identity)}:${bytesToBase64(signaturePublicKey)}`
}

async function fixture() {
  const cipherSuite = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const makeMember = (identity: number) =>
    generateKeyPackage({
      cipherSuite,
      credential: { credentialType: defaultCredentialTypes.basic, identity: new Uint8Array([identity]) },
    })
  const alice = await makeMember(1)
  const bob = await makeMember(2)
  const charlie = await makeMember(3)
  const approvals = new Set<string>()
  const authService: AuthenticationService = {
    batchSize: 32,
    async validateCredentialBatch(batches) {
      const requested = batches
        .flat()
        .map(({ credential, signaturePublicKey }) => approval(credential, signaturePublicKey))
      if (requested.some((item) => !approvals.has(item))) return { kind: "error", error: "Credential has no approval" }
      for (const item of requested) approvals.delete(item)
      return { kind: "ok" }
    },
  }
  const context = { cipherSuite, authService }
  const state = await createGroup({
    context,
    groupId: new Uint8Array([1]),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })
  return { context, state, alice, bob, charlie, approvals }
}

test("a prepared Add uses its approval once and can share a Welcome with an ordinary Add", async ({ expect }) => {
  const { context, state, alice, bob, charlie, approvals } = await fixture()
  approvals.add(approval(bob.publicPackage.leafNode.credential, bob.publicPackage.leafNode.signaturePublicKey))
  const prepared = await prepareAdd({ context, state, keyPackage: bob.publicPackage })
  expect(approvals.size).toBe(0)
  approvals.add(approval(charlie.publicPackage.leafNode.credential, charlie.publicPackage.leafNode.signaturePublicKey))
  const added = await createCommit({
    context,
    state,
    extraProposals: [prepared, { proposalType: defaultProposalTypes.add, add: { keyPackage: charlie.publicPackage } }],
  })
  expect(approvals.size).toBe(0)

  for (const member of [bob, charlie]) {
    for (const groupMember of [alice, bob, charlie]) {
      const { credential, signaturePublicKey } = groupMember.publicPackage.leafNode
      approvals.add(approval(credential, signaturePublicKey))
    }
    const joined = await joinGroup({
      context,
      welcome: added.welcome!.welcome,
      keyPackage: member.publicPackage,
      privateKeys: member.privatePackage,
      ratchetTree: added.newState.ratchetTree,
    })
    expect(joined.keySchedule.epochAuthenticator).toStrictEqual(added.newState.keySchedule.epochAuthenticator)
  }
})

test("PreparedAdd reuse requires the original object, package, and authentication service", async ({ expect }) => {
  const { context, state, bob, charlie, approvals } = await fixture()
  approvals.add(approval(bob.publicPackage.leafNode.credential, bob.publicPackage.leafNode.signaturePublicKey))
  const prepared = await prepareAdd({ context, state, keyPackage: bob.publicPackage })

  await expect(createCommit({ context, state, extraProposals: [{ ...prepared }] })).rejects.toThrow(UsageError)
  await expect(
    createCommit({
      context: { ...context, authService: { ...context.authService } },
      state,
      extraProposals: [prepared],
    }),
  ).rejects.toThrow(UsageError)

  prepared.proposal.add.keyPackage = charlie.publicPackage
  await expect(createCommit({ context, state, extraProposals: [prepared] })).rejects.toThrow(
    new UsageError("PreparedAdd was modified after preparation"),
  )
})
