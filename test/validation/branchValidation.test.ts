import type { ExpectStatic } from "vitest"
import { AuthenticationService, unsafeTestingAuthenticationService } from "../../src/authenticationService.js"
import { clientStateEncoder, createGroup, joinGroup } from "../../src/clientState.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { createCommit, createCommitInternal } from "../../src/createCommit.js"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import { ValidationError } from "../../src/mlsError.js"
import { pskTypes, resumptionPSKUsages } from "../../src/presharedkey.js"
import { joinGroupFromBranch } from "../../src/resumption.js"
import { credentialEquals } from "../../src/credential.js"
import { nodeTypes } from "../../src/nodeType.js"

const identityAuthService: AuthenticationService = {
  batchSize: 2,
  async validateCredentialBatch(batches) {
    for (const item of batches.flat()) {
      if (item.oldCredential !== undefined && !credentialEquals(item.credential, item.oldCredential.credential))
        return { kind: "error", error: "Credential does not continue the original identity" }
    }
    return { kind: "ok" }
  },
}

async function setupBranch(invalid: "outsider" | "cipher suite" | "aliases" | "valid", expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
  const makeKeyPackage = (identity: string, cipherSuite: CiphersuiteImpl = impl) =>
    generateKeyPackage({
      credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(identity) },
      cipherSuite,
    })
  const alice = await makeKeyPackage("alice")
  const bob = await makeKeyPackage("bob")
  const initial = await createGroup({
    context,
    groupId: new TextEncoder().encode("old-group"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })
  const added = await createCommit({
    context,
    state: initial,
    extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
    ratchetTreeExtension: true,
  })
  const oldState = await joinGroup({
    context,
    welcome: added.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
  })

  const branchImpl =
    invalid === "cipher suite" ? await getCiphersuiteImpl("MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519") : impl
  const branchContext = { ...context, cipherSuite: branchImpl }
  const newAlice = await makeKeyPackage(invalid === "aliases" ? "alice@new" : "alice", branchImpl)
  const newBob = await makeKeyPackage(invalid === "aliases" ? "bob@new" : "bob", branchImpl)
  const members = [newBob.publicPackage]
  if (invalid === "outsider") members.push((await makeKeyPackage("outsider", branchImpl)).publicPackage)

  // Build a Welcome with a genuine branch PSK, varying only membership or the cipher suite.
  const branch = await createGroup({
    context: branchContext,
    groupId: new TextEncoder().encode("branch-group"),
    keyPackage: newAlice.publicPackage,
    privateKeyPackage: newAlice.privatePackage,
  })
  const committed = await createCommitInternal({
    context: branchContext,
    state: branch,
    resumingFromState: added.newState,
    extraProposals: [
      ...members.map((keyPackage) => ({ proposalType: defaultProposalTypes.add, add: { keyPackage } })),
      {
        proposalType: defaultProposalTypes.psk,
        psk: {
          preSharedKeyId: {
            psktype: pskTypes.resumption,
            usage: resumptionPSKUsages.branch,
            pskGroupId: added.newState.groupContext.groupId,
            pskEpoch: added.newState.groupContext.epoch,
            pskNonce: branchImpl.rng.randomBytes(branchImpl.kdf.size),
          },
        },
      },
    ],
    ratchetTreeExtension: true,
  })
  expect(committed.newState.groupContext.epoch).toBe(1n)
  expect(committed.newState.groupContext.cipherSuite).toBe(branchImpl.id)

  return {
    params: {
      context: { ...branchContext, authService: identityAuthService },
      oldState,
      welcome: committed.welcome!.welcome,
      keyPackage: newBob.publicPackage,
      privateKeyPackage: newBob.privatePackage,
    },
    newState: committed.newState,
  }
}

test.concurrent.for([
  { invalid: "outsider", error: "Branch contains a member not present in the original group" },
  { invalid: "cipher suite", error: "Ciphersuite mismatch" },
] as const)("Branch join rejects an invalid $invalid in a Welcome", async ({ invalid, error }, { expect }) => {
  const { params } = await setupBranch(invalid, expect)
  const before = encode(clientStateEncoder, params.oldState)
  await expect(joinGroupFromBranch(params).then(() => undefined)).rejects.toThrow(new ValidationError(error))
  expect(encode(clientStateEncoder, params.oldState)).toStrictEqual(before)
})

test("Branch join supports application-defined credential equivalence", async () => {
  const { params, newState } = await setupBranch("aliases", expect)
  await expect(joinGroupFromBranch(params).then(() => undefined)).rejects.toThrow(
    new ValidationError("Branch contains a member not present in the original group"),
  )

  const decoder = new TextDecoder()
  const validateCredentialBatch = vi.fn<AuthenticationService["validateCredentialBatch"]>(async (batches) => {
    for (const item of batches.flat()) {
      if (item.oldCredential === undefined) continue
      const a = item.credential
      const b = item.oldCredential.credential
      if (
        !("identity" in a) ||
        !("identity" in b) ||
        decoder.decode(a.identity).split("@")[0] !== decoder.decode(b.identity).split("@")[0]
      )
        return { kind: "error", error: "Credential does not continue the original identity" }
    }
    return { kind: "ok" }
  })
  const joined = await joinGroupFromBranch({
    ...params,
    context: { ...params.context, authService: { batchSize: 2, validateCredentialBatch } },
  })
  expect(joined.keySchedule).toStrictEqual(newState.keySchedule)
  const checkedPairs = validateCredentialBatch.mock.calls
    .flatMap(([batches]) => batches.flat())
    .filter((item) => item.oldCredential !== undefined)
  for (const node of newState.ratchetTree) {
    if (node?.nodeType !== nodeTypes.leaf) continue
    const matchingOld = params.oldState.ratchetTree.find(
      (old) =>
        old?.nodeType === nodeTypes.leaf &&
        "identity" in old.leaf.credential &&
        "identity" in node.leaf.credential &&
        decoder.decode(node.leaf.credential.identity).split("@")[0] === decoder.decode(old.leaf.credential.identity),
    )
    if (matchingOld?.nodeType !== nodeTypes.leaf) throw new Error("Expected original member")
    expect(checkedPairs).toContainEqual({
      credential: node.leaf.credential,
      signaturePublicKey: node.leaf.signaturePublicKey,
      oldCredential: {
        credential: matchingOld.leaf.credential,
        signaturePublicKey: matchingOld.leaf.signaturePublicKey,
      },
    })
  }
})

test.concurrent.for([1, 2])(
  "Branch join batches unchanged credentials with their original keys, batchSize=%s",
  async (batchSize, { expect }) => {
    const { params, newState } = await setupBranch("valid", expect)
    const validateCredentialBatch = vi.fn<AuthenticationService["validateCredentialBatch"]>((batches) =>
      identityAuthService.validateCredentialBatch(batches),
    )
    const joined = await joinGroupFromBranch({
      ...params,
      context: { ...params.context, authService: { batchSize, validateCredentialBatch } },
    })
    expect(joined.keySchedule).toStrictEqual(newState.keySchedule)
    const continuityCalls = validateCredentialBatch.mock.calls
      .map(([batches]) => batches)
      .filter((batches) => batches.flat().some((item) => item.oldCredential !== undefined))
    expect(continuityCalls).toHaveLength(1)
    const originalMembers = params.oldState.ratchetTree.flatMap((node) =>
      node?.nodeType === nodeTypes.leaf
        ? [{ credential: node.leaf.credential, signaturePublicKey: node.leaf.signaturePublicKey }]
        : [],
    )
    const expectedPairs = newState.ratchetTree.flatMap((node) =>
      node?.nodeType === nodeTypes.leaf
        ? [
            {
              credential: node.leaf.credential,
              signaturePublicKey: node.leaf.signaturePublicKey,
              oldCredential: originalMembers.find((old) => credentialEquals(old.credential, node.leaf.credential)),
            },
          ]
        : [],
    )
    expect(continuityCalls[0]!.flat()).toStrictEqual(expectedPairs)
    expect(continuityCalls[0]!.every((batch) => batch.length <= batchSize)).toBe(true)
  },
)

test("Branch join respects an authentication-service rejection even when credentials are unchanged", async () => {
  const { params } = await setupBranch("valid", expect)
  const authService: AuthenticationService = {
    batchSize: 2,
    async validateCredentialBatch(batches) {
      return batches.flat().some((item) => item.oldCredential !== undefined)
        ? { kind: "error", error: "Credential continuity rejected" }
        : { kind: "ok" }
    },
  }
  const before = encode(clientStateEncoder, params.oldState)
  await expect(
    joinGroupFromBranch({ ...params, context: { ...params.context, authService } }).then(() => undefined),
  ).rejects.toThrow(new ValidationError("Branch contains a member not present in the original group"))
  expect(encode(clientStateEncoder, params.oldState)).toStrictEqual(before)
})
