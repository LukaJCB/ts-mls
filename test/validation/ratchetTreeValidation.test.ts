import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup } from "../../src/clientState.js"
import { validateRatchetTree } from "../../src/validation.js"
import {
  generateKeyPackage as generateKeyPackageBase,
  generateKeyPackageWithKey as generateKeyPackageWithKeyBase,
} from "../../src/keyPackage.js"
import { Credential } from "../../src/credential.js"
import { CiphersuiteImpl, CiphersuiteName, ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { CryptoVerificationError, UsageError, ValidationError } from "../../src/mlsError.js"
import { ratchetTreeEncoder, RatchetTree, addLeafNodeMutable } from "../../src/ratchetTree.js"
import { GroupContext } from "../../src/groupContext.js"
import { defaultLifetimeConfig } from "../../src/lifetimeConfig.js"
import { AuthenticationService, unsafeTestingAuthenticationService } from "../../src/authenticationService.js"

import { Proposal } from "../../src/proposal.js"
import {
  createCommit as createCommitBase,
  createGroupInfoWithExternalPubAndRatchetTree,
  joinGroupExternal,
} from "../../src/createCommit.js"
import type { CreateCommitOptions } from "../../src/createCommit.js"
import type { ClientState } from "../../src/clientState.js"
import type { MlsContext } from "../../src/mlsContext.js"
import { ratchetTreeFromExtension } from "../../src/groupInfo.js"
import { treeHashRoot } from "../../src/treeHash.js"
import { protocolVersions, ProtocolVersionValue } from "../../src/protocolVersion.js"
import { signLeafNodeCommit, signLeafNodeKeyPackage } from "../../src/leafNode.js"
import { nodeToLeafIndex, toNodeIndex } from "../../src/treemath.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { defaultExtensionTypes } from "../../src/defaultExtensionType.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultCapabilities } from "../../src/defaultCapabilities.js"
import { leafNodeSources } from "../../src/leafNodeSource.js"
import { nodeTypes } from "../../src/nodeType.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { processKeyPackage, processMessage } from "../../src/processMessages.js"
import { wireformats } from "../../src/wireformat.js"
import { createContentCommitSignature } from "../../src/framedContent.js"
import { protectPublicMessage } from "../../src/messageProtectionPublic.js"
import { contentTypes } from "../../src/contentType.js"
import { MlsFramedMessage, MlsPublicMessage } from "../../src/message.js"
import { proposalOrRefTypes } from "../../src/proposalOrRefType.js"
import { fastEqual } from "../../src/util/byteArray.js"

type CommitContext = MlsContext & { state: ClientState }

const generateKeyPackage = (params: Parameters<typeof generateKeyPackageBase>[0]) => generateKeyPackageBase(params)

const generateKeyPackageWithKey = (params: Parameters<typeof generateKeyPackageWithKeyBase>[0]) =>
  generateKeyPackageWithKeyBase(params)

const generateDefaultKeyPackage = (credential: Credential, cipherSuite: CiphersuiteImpl) =>
  generateKeyPackage({
    credential,
    cipherSuite,
  })

const generateDefaultKeyPackageWithKey = (
  credential: Credential,
  signatureKeyPair: { signKey: Uint8Array; publicKey: Uint8Array },
  cipherSuite: CiphersuiteImpl,
) =>
  generateKeyPackageWithKey({
    credential,

    signatureKeyPair,
    cipherSuite,
  })

const createCommit = (context: CommitContext, options?: CreateCommitOptions) => {
  const { state, ...baseContext } = context
  return createCommitBase({ context: baseContext, state, ...(options ?? {}) })
}

async function resignPublicCommitWithProposals(
  state: ClientState,
  message: MlsFramedMessage,
  proposals: Proposal[],
  cs: CiphersuiteImpl,
): Promise<MlsPublicMessage> {
  if (message.wireformat !== wireformats.mls_public_message) throw new Error("expected a public commit")
  const { content, auth } = message.publicMessage
  if (content.contentType !== contentTypes.commit) throw new Error("expected commit content")

  const { framedContent, signature } = await createContentCommitSignature(
    state.groupContext,
    "mls_public_message",
    {
      ...content.commit,
      proposals: proposals.map((proposal) => ({ proposalOrRefType: proposalOrRefTypes.proposal, proposal })),
    },
    content.sender,
    content.authenticatedData,
    state.signaturePrivateKey,
    cs.signature,
  )

  // Recompute the signature and membership tag so malformed proposals reach
  // receiver validation. They must fail before the reused confirmation tag is checked.
  const publicMessage = await protectPublicMessage(
    state.keySchedule.membershipKey,
    state.groupContext,
    { wireformat: wireformats.mls_public_message, content: framedContent, auth: { ...auth, signature } },
    cs,
  )
  return { ...message, publicMessage }
}

describe("Ratchet Tree Validation", () => {
  const suites = Object.keys(ciphersuites)

  test.concurrent.for([
    { name: "accepts exactly the credential types in use", supported: [[1], [1]], valid: true },
    {
      name: "accepts additional commonly supported credential types",
      supported: [
        [1, 2],
        [1, 2],
      ],
      valid: true,
    },
    {
      name: "accepts different capabilities with a shared supported credential",
      supported: [[1, 2], [1]],
      valid: true,
    },
    { name: "rejects credential types unsupported by one member", supported: [[1], [2]], valid: false },
  ])("$name", async ({ supported, valid }, { expect }) => {
    const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
    const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
    const makeMember = (identity: string, credentials: number[]) =>
      generateKeyPackage({
        credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(identity) },
        capabilities: { ...defaultCapabilities(), credentials },
        cipherSuite: impl,
      })
    const [alice, bob] = await Promise.all([makeMember("alice", supported[0]!), makeMember("bob", supported[1]!)])
    const group = await createGroup({
      context,
      groupId: new TextEncoder().encode("credential-capabilities"),
      keyPackage: alice.publicPackage,
      privateKeyPackage: alice.privatePackage,
    })
    const tree: RatchetTree = [
      { nodeType: nodeTypes.leaf, leaf: alice.publicPackage.leafNode },
      undefined,
      { nodeType: nodeTypes.leaf, leaf: bob.publicPackage.leafNode },
    ]
    const treeHash = await treeHashRoot(tree, impl.hash)
    const error = await validateRatchetTree(
      tree,
      { ...group.groupContext, treeHash },
      defaultLifetimeConfig,
      context.authService,
      treeHash,
      impl,
    )
    if (valid) expect(error).toBeUndefined()
    else
      expect(error).toEqual(new ValidationError("LeafNode has credential that is not supported by member of the group"))
  })

  test.concurrent.for(suites)("structural integrity %s", async (cs, { expect }) => {
    await testStructuralIntegrity(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid parent hash %s", async (cs, { expect }) => {
    await testInvalidParentHash(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid tree hash %s", async (cs, { expect }) => {
    await testInvalidTreeHash(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("hpke public keys not unique %s", async (cs, { expect }) => {
    await testHpkePublicKeysNotUnique(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("UpdatePath HPKE public keys cannot duplicate tree keys %s", async (cs, { expect }) => {
    await testUpdatePathHpkePublicKeyNotUnique(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("signature key not unique %s", async (cs, { expect }) => {
    await testSignatureKeyNotUnique(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid leaf node signature (commit) %s", async (cs, { expect }) => {
    await testInvalidLeafNodeSignature(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid leaf node signature (key package) %s", async (cs, { expect }) => {
    await testInvalidLeafNodeSignatureKeyPackage(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid keypackage signature %s", async (cs, { expect }) => {
    await testInvalidKeyPackageSignature(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid cipher suite %s", async (cs, { expect }) => {
    await testInvalidCipherSuite(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid mls version %s", async (cs, { expect }) => {
    await testInvalidMlsVersion(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("invalid credential %s", async (cs, { expect }) => {
    await testInvalidCredential(cs as CiphersuiteName, expect)
  })

  test.concurrent.for(suites)("Authentication Batching %s", async (cs, { expect }) => {
    await testAuthenticationBatching(cs as CiphersuiteName, expect)
  })
})

async function testAuthenticationBatching(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const alice = await generateDefaultKeyPackage(
    { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("alice") },
    impl,
  )
  const bob = await generateDefaultKeyPackage(
    { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("bob") },
    impl,
  )

  let aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId: new TextEncoder().encode("group1"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const addBobCommit = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
    },
  )
  aliceGroup = addBobCommit.newState

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)
  const tree = ratchetTreeFromExtension(groupInfo)!
  for (const batchSize of [1, 2]) {
    const batches: number[] = []
    const batchedAuthService: AuthenticationService = {
      async validateCredentialBatch(batch) {
        expect(batch.flat()).toStrictEqual([
          {
            credential: alice.publicPackage.leafNode.credential,
            signaturePublicKey: alice.publicPackage.leafNode.signaturePublicKey,
          },
          {
            credential: bob.publicPackage.leafNode.credential,
            signaturePublicKey: bob.publicPackage.leafNode.signaturePublicKey,
          },
        ])
        batches.push(...batch.map((n) => n.length))
        return { kind: "ok" }
      },
      batchSize,
    }

    await expect(
      validateRatchetTree(
        tree,
        groupInfo.groupContext,
        defaultLifetimeConfig,
        batchedAuthService,
        groupInfo.groupContext.treeHash,
        impl,
      ),
    ).resolves.toBeUndefined()
    expect(batches).toEqual(batchSize === 1 ? [1, 1] : [2])

    const rejectedBatchAuthService: AuthenticationService = {
      ...batchedAuthService,
      async validateCredentialBatch() {
        return { kind: "error", error: "unavailable" }
      },
    }

    const error = await validateRatchetTree(
      tree,
      groupInfo.groupContext,
      defaultLifetimeConfig,
      rejectedBatchAuthService,
      groupInfo.groupContext.treeHash,
      impl,
    )
    expect(error).toEqual(new ValidationError("Could not validate credentials: unavailable"))
  }

  const err2 = await validateRatchetTree(
    tree,
    groupInfo.groupContext,
    defaultLifetimeConfig,
    { ...unsafeTestingAuthenticationService, batchSize: 0 },
    groupInfo.groupContext.treeHash,
    impl,
  )
  expect(err2).toEqual(new UsageError("batchSize should not be less than 1"))

  let signerChecks = 0
  const rejectSigner: AuthenticationService = {
    batchSize: 1,
    async validateCredentialBatch(batches) {
      const signer = batches
        .flat()
        .find(({ signaturePublicKey }) =>
          fastEqual(signaturePublicKey, alice.publicPackage.leafNode.signaturePublicKey),
        )
      if (signer !== undefined) {
        expect(signer).toStrictEqual({
          credential: alice.publicPackage.leafNode.credential,
          signaturePublicKey: alice.publicPackage.leafNode.signaturePublicKey,
        })
        signerChecks++
        return { kind: "error", error: "signer rejected" }
      }
      return { kind: "ok" }
    },
  }

  await expect(
    joinGroup({
      context: { cipherSuite: impl, authService: rejectSigner },
      welcome: addBobCommit.welcome!.welcome,
      keyPackage: bob.publicPackage,
      privateKeys: bob.privatePackage,
      ratchetTree: tree,
    }),
  ).rejects.toThrow(new ValidationError("Could not validate credentials: signer rejected"))

  const charlie = await generateDefaultKeyPackage(
    { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("charlie") },
    impl,
  )
  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: rejectSigner },
      groupInfo,
      resync: false,
      keyPackage: charlie.publicPackage,
      privateKeys: charlie.privatePackage,
      tree,
    }),
  ).rejects.toThrow(new ValidationError("Could not validate credentials: signer rejected"))
  expect(signerChecks).toBe(2)
}

async function testStructuralIntegrity(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }

  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

  const validLeafNode = alice.publicPackage.leafNode
  // Make the first node a parent node, which is invalid for a leaf position
  const invalidTree: RatchetTree = [
    {
      nodeType: nodeTypes.parent,
      parent: {
        unmergedLeaves: [],
        parentHash: new Uint8Array(),
        hpkePublicKey: new Uint8Array(),
      },
    },
    { nodeType: nodeTypes.leaf, leaf: validLeafNode },
    { nodeType: nodeTypes.leaf, leaf: validLeafNode },
  ]

  const groupContext: GroupContext = {
    version: protocolVersions.mls10,
    cipherSuite: ciphersuites[cipherSuite],
    epoch: 0n,
    treeHash: new Uint8Array(),
    groupId: new Uint8Array(),
    extensions: [],
    confirmedTranscriptHash: new Uint8Array(),
  }

  const error = await validateRatchetTree(
    invalidTree,
    groupContext,
    defaultLifetimeConfig,
    unsafeTestingAuthenticationService,
    new Uint8Array(),
    impl,
  )

  expect(error).toBeInstanceOf(ValidationError)
  expect(error?.message).toBe("Received Ratchet Tree is not structurally sound")
}

async function testInvalidParentHash(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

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
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const emptyCommitResult = await createCommit({
    state: aliceGroup,
    cipherSuite: impl,
    authService: unsafeTestingAuthenticationService,
  })

  aliceGroup = emptyCommitResult.newState

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)

  //modify parent hash
  const tree = ratchetTreeFromExtension(groupInfo)!

  if (tree[0]!.nodeType === nodeTypes.parent || tree[0]!.leaf.leafNodeSource !== leafNodeSources.commit)
    throw new Error("expected leaf")

  // flip a byte in the parent hash to invalidate it
  tree[0]!.leaf.parentHash[0] = (tree[0]!.leaf.parentHash[0]! + 1) & 0xff

  await resignLeafNode(tree, 0, groupId, alice.privatePackage.signaturePrivateKey, impl)

  const treeExtension = groupInfo.extensions.find((ex) => ex.extensionType === defaultExtensionTypes.ratchet_tree)

  treeExtension!.extensionData = encode(ratchetTreeEncoder, tree)

  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      groupInfo,
      keyPackage: charlie.publicPackage,
      privateKeys: charlie.privatePackage,
      resync: false,
    }),
  ).rejects.toThrow(new CryptoVerificationError("Unable to verify parent hash"))
}

async function resignLeafNode(
  tree: RatchetTree,
  nodeIndex: number,
  groupId: Uint8Array,
  privateKey: Uint8Array,
  impl: CiphersuiteImpl,
) {
  if (tree[nodeIndex]!.nodeType === nodeTypes.parent) throw new Error("expected leaf")
  if (tree[nodeIndex]?.leaf.leafNodeSource === leafNodeSources.commit) {
    const newLeaf = {
      ...tree[nodeIndex].leaf,

      leafNodeSource: tree[nodeIndex].leaf.leafNodeSource,
      groupId,
      leafIndex: nodeToLeafIndex(toNodeIndex(nodeIndex)),
    }
    const signed = await signLeafNodeCommit(newLeaf, privateKey, impl.signature)
    tree[nodeIndex].leaf.signature = signed.signature
  } else if (tree[nodeIndex]?.leaf.leafNodeSource === leafNodeSources.key_package) {
    const signed = await signLeafNodeKeyPackage(
      { ...tree[nodeIndex]?.leaf, leafNodeSource: leafNodeSources.key_package },
      privateKey,
      impl.signature,
    )
    tree[nodeIndex].leaf.signature = signed.signature
  } else {
    throw new Error("Couldn't sign")
  }
}

async function testHpkePublicKeysNotUnique(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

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
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const emptyCommitResult = await createCommit({
    state: aliceGroup,
    cipherSuite: impl,
    authService: unsafeTestingAuthenticationService,
  })

  aliceGroup = emptyCommitResult.newState

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)

  //modify alice's public key
  const tree = ratchetTreeFromExtension(groupInfo)!

  if (tree[0]!.nodeType === nodeTypes.parent || tree[2]!.nodeType === nodeTypes.parent) throw new Error("expected leaf")

  tree[0]!.leaf.hpkePublicKey = tree[2]!.leaf.hpkePublicKey

  await resignLeafNode(tree, 0, groupId, alice.privatePackage.signaturePrivateKey, impl)

  const treeExtension = groupInfo.extensions.find((ex) => ex.extensionType === defaultExtensionTypes.ratchet_tree)

  treeExtension!.extensionData = encode(ratchetTreeEncoder, tree)

  groupInfo.groupContext.treeHash = await treeHashRoot(tree, impl.hash)

  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      groupInfo,
      keyPackage: charlie.publicPackage,
      privateKeys: charlie.privatePackage,
      resync: false,
    }),
  ).rejects.toThrow(new ValidationError("hpke keys not unique"))
}

async function testUpdatePathHpkePublicKeyNotUnique(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }

  const alice = await generateDefaultKeyPackage(
    { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("alice") },
    impl,
  )
  const bob = await generateDefaultKeyPackage(
    { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("bob") },
    impl,
  )

  let aliceGroup = await createGroup({
    context,
    groupId: new TextEncoder().encode("group1"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const addBobCommit = await createCommit(
    { ...context, state: aliceGroup },
    { extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }] },
  )
  aliceGroup = addBobCommit.newState

  const bobGroup = await joinGroup({
    context,
    welcome: addBobCommit.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  const updateCommit = await createCommit(
    { ...context, state: aliceGroup },
    { leafNodePatch: {}, wireAsPublicMessage: true },
  )

  if (updateCommit.commit.wireformat !== wireformats.mls_public_message) throw new Error("expected a public commit")

  const content = updateCommit.commit.publicMessage.content
  if (content.contentType !== contentTypes.commit) throw new Error("expected commit content")

  const updatePath = content.commit.path
  if (updatePath === undefined || updatePath.nodes.length === 0) throw new Error("expected an UpdatePath")

  updatePath.nodes[0]!.hpkePublicKey = bob.publicPackage.leafNode.hpkePublicKey

  const { framedContent, signature } = await createContentCommitSignature(
    aliceGroup.groupContext,
    "mls_public_message",
    content.commit,
    content.sender,
    content.authenticatedData,
    aliceGroup.signaturePrivateKey,
    impl.signature,
  )
  const publicMessage = await protectPublicMessage(
    aliceGroup.keySchedule.membershipKey,
    aliceGroup.groupContext,
    {
      wireformat: wireformats.mls_public_message,
      content: framedContent,
      auth: { ...updateCommit.commit.publicMessage.auth, signature },
    },
    impl,
  )

  await expect(
    processMessage({
      context,
      state: bobGroup,
      message: { ...updateCommit.commit, publicMessage },
    }),
  ).rejects.toThrow(new ValidationError("hpke keys not unique"))
}

async function testInvalidLeafNodeSignature(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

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
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const emptyCommitResult = await createCommit({
    state: aliceGroup,
    cipherSuite: impl,
    authService: unsafeTestingAuthenticationService,
  })

  aliceGroup = emptyCommitResult.newState

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)

  //tamper with a leaf node signature
  const tree = ratchetTreeFromExtension(groupInfo)!

  if (tree[0] === undefined || tree[0].nodeType === nodeTypes.parent) throw new Error("expected leaf")

  // flip a byte in the signature to invalidate it
  tree[0].leaf.signature[0] = (tree[0].leaf.signature[0]! + 1) & 0xff

  const treeExtension = groupInfo.extensions.find((ex) => ex.extensionType === defaultExtensionTypes.ratchet_tree)

  treeExtension!.extensionData = encode(ratchetTreeEncoder, tree)

  groupInfo.groupContext.treeHash = await treeHashRoot(tree, impl.hash)

  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      groupInfo,
      keyPackage: charlie.publicPackage,
      privateKeys: charlie.privatePackage,
      resync: false,
    }),
  ).rejects.toThrow(new CryptoVerificationError("Could not verify leaf node signature"))
}

async function testInvalidLeafNodeSignatureKeyPackage(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

  const groupId = new TextEncoder().encode("group1")

  const aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)

  // tamper with the key_package leaf node signature
  const tree = ratchetTreeFromExtension(groupInfo)!

  if (
    tree[0] === undefined ||
    tree[0].nodeType === nodeTypes.parent ||
    tree[0].leaf.leafNodeSource !== leafNodeSources.key_package
  )
    throw new Error("expected key_package leaf source")

  // flip a byte in the signature to invalidate it
  tree[0].leaf.signature[0] = (tree[0].leaf.signature[0]! + 1) & 0xff

  const treeExtension = groupInfo.extensions.find((ex) => ex.extensionType === defaultExtensionTypes.ratchet_tree)

  treeExtension!.extensionData = encode(ratchetTreeEncoder, tree)

  groupInfo.groupContext.treeHash = await treeHashRoot(tree, impl.hash)

  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      groupInfo,
      keyPackage: bob.publicPackage,
      privateKeys: bob.privatePackage,
      resync: false,
    }),
  ).rejects.toThrow(new CryptoVerificationError("Could not verify leaf node signature"))
}

async function testInvalidKeyPackageSignature(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

  const groupId = new TextEncoder().encode("group1")

  const aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  // create an add proposal with a tampered keypackage signature
  bob.publicPackage.signature[0] = (bob.publicPackage.signature[0]! + 1) & 0xff

  await expect(
    processKeyPackage({
      context: {
        cipherSuite: impl,
        authService: unsafeTestingAuthenticationService,
      },
      state: aliceGroup,
      keyPackage: bob.publicPackage,
    }),
  ).rejects.toThrow(new CryptoVerificationError("Invalid keypackage signature"))
}

async function testInvalidCipherSuite(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

  const groupId = new TextEncoder().encode("group1")

  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }

  let aliceGroup = await createGroup({
    context,
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const bobGroup = await joinGroup({
    context,
    welcome: addBobCommitResult.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const addCharlieProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: charlie.publicPackage,
    },
  }

  const validCommit = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addCharlieProposal],
      wireAsPublicMessage: true,
    },
  )

  const invalidAdd: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: { ...charlie.publicPackage, cipherSuite: 0xffff } },
  }
  await expect(createCommit({ ...context, state: aliceGroup }, { extraProposals: [invalidAdd] })).rejects.toThrow(
    new ValidationError("Invalid CipherSuite"),
  )

  const invalidCommit = await resignPublicCommitWithProposals(aliceGroup, validCommit.commit, [invalidAdd], impl)
  await expect(processMessage({ context, state: bobGroup, message: invalidCommit })).rejects.toThrow(
    new ValidationError("Invalid CipherSuite"),
  )
}

async function testInvalidMlsVersion(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

  const groupId = new TextEncoder().encode("group1")
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }

  let aliceGroup = await createGroup({
    context,
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const bobGroup = await joinGroup({
    context,
    welcome: addBobCommitResult.welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const addCharlieProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: charlie.publicPackage,
    },
  }

  const validCommit = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addCharlieProposal],
      wireAsPublicMessage: true,
    },
  )

  const invalidAdd: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: { ...charlie.publicPackage, version: 2 as ProtocolVersionValue } },
  }
  await expect(createCommit({ ...context, state: aliceGroup }, { extraProposals: [invalidAdd] })).rejects.toThrow(
    new ValidationError("Invalid mls version"),
  )

  const invalidCommit = await resignPublicCommitWithProposals(aliceGroup, validCommit.commit, [invalidAdd], impl)
  await expect(processMessage({ context, state: bobGroup, message: invalidCommit })).rejects.toThrow(
    new ValidationError("Invalid mls version"),
  )
}

async function testInvalidCredential(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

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
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const emptyCommitResult = await createCommit({
    state: aliceGroup,
    cipherSuite: impl,
    authService: unsafeTestingAuthenticationService,
  })

  aliceGroup = emptyCommitResult.newState

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)

  const tree = ratchetTreeFromExtension(groupInfo)!

  // create an auth service that rejects all credentials
  const badAuthService: AuthenticationService = {
    async validateCredentialBatch(_batch) {
      return { kind: "error", error: "error" }
    },
    batchSize: 32,
  }

  const err = await validateRatchetTree(
    tree,
    groupInfo.groupContext,
    defaultLifetimeConfig,
    badAuthService,
    groupInfo.groupContext.treeHash,
    impl,
  )

  expect(err).toBeInstanceOf(ValidationError)
  expect(err?.message).toBe("Could not validate credentials: error")
}

async function testSignatureKeyNotUnique(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const sigKeys = await impl.signature.keygen()

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackageWithKey(aliceCredential, sigKeys, impl)

  const groupId = new TextEncoder().encode("group1")

  const aliceGroup = await createGroup({
    context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
    groupId,
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const bobCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("bob"),
  }
  const bob = await generateDefaultKeyPackageWithKey(bobCredential, sigKeys, impl)

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)
  const tree = ratchetTreeFromExtension(groupInfo)!

  // manually add bob with same signature key
  addLeafNodeMutable(tree, bob.publicPackage.leafNode)

  const treeExtension = groupInfo.extensions.find((ex) => ex.extensionType === defaultExtensionTypes.ratchet_tree)
  treeExtension!.extensionData = encode(ratchetTreeEncoder, tree)

  groupInfo.groupContext.treeHash = await treeHashRoot(tree, impl.hash)

  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      groupInfo,
      keyPackage: charlie.publicPackage,
      privateKeys: charlie.privatePackage,
      resync: false,
    }),
  ).rejects.toThrow(new ValidationError("signature keys not unique"))
}

async function testInvalidTreeHash(cipherSuite: CiphersuiteName, expect: ExpectStatic) {
  const impl = await getCiphersuiteImpl(cipherSuite)

  const aliceCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("alice"),
  }
  const alice = await generateDefaultKeyPackage(aliceCredential, impl)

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
  const bob = await generateDefaultKeyPackage(bobCredential, impl)

  const charlieCredential: Credential = {
    credentialType: defaultCredentialTypes.basic,
    identity: new TextEncoder().encode("charlie"),
  }
  const charlie = await generateDefaultKeyPackage(charlieCredential, impl)

  const addBobProposal: Proposal = {
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: bob.publicPackage,
    },
  }

  const addBobCommitResult = await createCommit(
    {
      state: aliceGroup,
      cipherSuite: impl,
      authService: unsafeTestingAuthenticationService,
    },
    {
      extraProposals: [addBobProposal],
    },
  )

  aliceGroup = addBobCommitResult.newState

  const emptyCommitResult = await createCommit({
    state: aliceGroup,
    cipherSuite: impl,
    authService: unsafeTestingAuthenticationService,
  })

  aliceGroup = emptyCommitResult.newState

  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(aliceGroup, [], impl)

  // flip a byte in the tree hash to invalidate it
  groupInfo.groupContext.treeHash[0] = (groupInfo.groupContext.treeHash[0]! + 1) & 0xff

  await expect(
    joinGroupExternal({
      context: { cipherSuite: impl, authService: unsafeTestingAuthenticationService },
      groupInfo,
      keyPackage: charlie.publicPackage,
      privateKeys: charlie.privatePackage,
      resync: false,
    }),
  ).rejects.toThrow(new ValidationError("Unable to verify tree hash"))
}
