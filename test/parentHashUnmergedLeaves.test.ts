import { hexToBytes } from "@noble/ciphers/utils.js"
import json from "../test_vectors/tree-validation.json"
import { createGroup, joinGroup, ClientState } from "../src/clientState.js"
import { createCommit } from "../src/createCommit.js"
import { processMessage } from "../src/processMessages.js"
import { CiphersuiteImpl } from "../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../src/crypto/getCiphersuiteImpl.js"
import { defaultCryptoProvider } from "../src/index.js"
import { generateKeyPackage } from "../src/keyPackage.js"
import { defaultCredentialTypes } from "../src/defaultCredentialType.js"
import { defaultProposalTypes } from "../src/defaultProposalType.js"
import { unsafeTestingAuthenticationService } from "../src/authenticationService.js"
import { defaultLifetimeConfig } from "../src/lifetimeConfig.js"
import { CryptoVerificationError, ValidationError } from "../src/mlsError.js"
import { nodeTypes } from "../src/nodeType.js"
import { verifyParentHashes } from "../src/parentHash.js"
import { ProposalAdd } from "../src/proposal.js"
import { RatchetTree, ratchetTreeDecoder, removeLeaves } from "../src/ratchetTree.js"
import { treeHash, treeHashRoot, treeHashWithoutLeaves } from "../src/treeHash.js"
import { LeafIndex, toLeafIndex, toNodeIndex } from "../src/treemath.js"
import { validateRatchetTree } from "../src/validation.js"

const vectors = json.map((x, index) => {
  const decoded = ratchetTreeDecoder(hexToBytes(x.tree), 0)
  if (decoded === undefined) throw new Error("could not decode tree")
  return [index, { cipherSuite: x.cipher_suite, tree: decoded[0] }] as const
})

const hasUnmergedLeaves = (tree: RatchetTree) =>
  tree.some((n) => n?.nodeType === nodeTypes.parent && n.parent.unmergedLeaves.length > 0)

describe("treeHashWithoutLeaves", () => {
  test.concurrent.each(vectors)(
    "matches the tree hash of a copy without those leaves (tree-validation vector %i)",
    async (_index, { cipherSuite, tree }) => {
      const impl = await defaultCryptoProvider.getCiphersuiteImpl(cipherSuite)
      const leaves = tree.flatMap((n, i) => (i % 2 === 0 && n !== undefined ? [toLeafIndex(i / 2)] : []))
      const unmerged = tree.flatMap((n) =>
        n?.nodeType === nodeTypes.parent ? n.parent.unmergedLeaves.map(toLeafIndex) : [],
      )
      const removedSets: LeafIndex[][] = [
        unmerged,
        leaves.slice(0, 1),
        leaves.filter((_, i) => i % 3 === 0),
        leaves.slice(-2),
      ].filter((s) => s.length > 0)

      const cache: (Uint8Array | undefined)[] = []
      for (const removed of removedSets) {
        const copy = removeLeaves(tree, removed)
        for (let i = 0; i < tree.length; i++) {
          const nodeIndex = toNodeIndex(i)
          expect(await treeHashWithoutLeaves(tree, nodeIndex, removed, impl.hash, cache)).toStrictEqual(
            await treeHash(copy, nodeIndex, impl.hash),
          )
        }
      }
    },
  )
})

describe("verifyParentHashes with unmerged leaves", () => {
  const withUnmerged = vectors.filter(([, { tree }]) => hasUnmergedLeaves(tree))

  test("the tree-validation vectors include trees with unmerged leaves", () => {
    expect(withUnmerged.length).toBeGreaterThan(0)
  })

  test.concurrent.each(withUnmerged)(
    "rejects a modified parent_hash or encryption_key (tree-validation vector %i)",
    async (_index, { cipherSuite, tree }) => {
      const impl = await defaultCryptoProvider.getCiphersuiteImpl(cipherSuite)
      expect(await verifyParentHashes(tree, impl.hash, [])).toBe(true)

      let tampered = 0
      for (const [i, n] of tree.entries()) {
        if (n?.nodeType !== nodeTypes.parent) continue
        for (const field of ["parentHash", "hpkePublicKey"] as const) {
          // the root's parent hash is empty
          if (n.parent[field].length === 0) continue
          const value = n.parent[field].slice()
          value[0]! ^= 0x01
          const copy = tree.slice()
          copy[i] = { ...n, parent: { ...n.parent, [field]: value } }
          expect(await verifyParentHashes(copy, impl.hash, [])).toBe(false)
          tampered++
        }
      }
      expect(tampered).toBeGreaterThan(0)
    },
  )
})

const cipherSuiteName = "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519"

async function member(impl: CiphersuiteImpl, name: string) {
  return generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(name) },
    cipherSuite: impl,
  })
}

const addProposal = (kp: Awaited<ReturnType<typeof member>>): ProposalAdd => ({
  proposalType: defaultProposalTypes.add,
  add: { keyPackage: kp.publicPackage },
})

/**
 * Builds a group in rounds: the creator adds a batch of members, the last of them joins and commits (filling the
 * parent nodes on its path), and the creator adds the next batch below those parents, so they get unmerged leaves.
 */
async function buildGroup(impl: CiphersuiteImpl, size: number, batchSize: number) {
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
  const creator = await member(impl, "creator")
  let state: ClientState = await createGroup({
    context,
    groupId: new TextEncoder().encode("group"),
    keyPackage: creator.publicPackage,
    privateKeyPackage: creator.privatePackage,
  })

  let members = 1
  while (members < size) {
    const count = Math.min(batchSize, size - members)
    const batch = await Promise.all(Array.from({ length: count }, (_, i) => member(impl, `member-${members + i}`)))
    const added = await createCommit({ context, state, extraProposals: batch.map(addProposal) })
    state = added.newState
    members += count
    if (members === size) break

    const committer = batch[count - 1]!
    const committerState = await joinGroup({
      context,
      welcome: added.welcome!.welcome,
      keyPackage: committer.publicPackage,
      privateKeys: committer.privatePackage,
      ratchetTree: state.ratchetTree,
    })
    const { commit } = await createCommit({ context, state: committerState })
    const processed = await processMessage({ context, state, message: commit })
    if (processed.kind !== "newState") throw new Error("Expected new state")
    state = processed.newState
  }
  return state
}

describe("parent hash verification cost", () => {
  test("rejects an intermediate parent missing an unmerged leaf", async () => {
    const impl = await getCiphersuiteImpl(cipherSuiteName)
    const state = await buildGroup(impl, 64, 8)
    const tree = state.ratchetTree.slice()
    const intermediate = tree[47]
    if (intermediate?.nodeType !== nodeTypes.parent) throw new Error("Expected intermediate parent")
    expect(intermediate.parent.unmergedLeaves).toContain(26)
    tree[47] = {
      ...intermediate,
      parent: {
        ...intermediate.parent,
        unmergedLeaves: intermediate.parent.unmergedLeaves.filter((leaf) => leaf !== 26),
      },
    }
    const error = await validateRatchetTree(
      tree,
      state.groupContext,
      defaultLifetimeConfig,
      unsafeTestingAuthenticationService,
      state.groupContext.treeHash,
      impl,
    )
    expect(error).toEqual(new ValidationError("non-blank intermediate node must list leaf node in its unmerged_leaves"))
  })

  test("hashes each node about once when the tree has many unmerged leaves", async () => {
    const impl = await getCiphersuiteImpl(cipherSuiteName)
    const { ratchetTree } = await buildGroup(impl, 64, 8)
    expect(hasUnmergedLeaves(ratchetTree)).toBe(true)

    let digests = 0
    const countingHash = {
      ...impl.hash,
      digest: (data: Uint8Array) => {
        digests++
        return impl.hash.digest(data)
      },
    }

    expect(await verifyParentHashes(ratchetTree, countingHash, [])).toBe(true)
    // Before, every parent with unmerged leaves hashed its whole sibling subtree again without the cache, once
    // for each child below it (1,280 digests for this tree, 6,000 to 66,000 for 256 members).
    expect(digests).toBeLessThan(2 * ratchetTree.length)
  }, 60000)
})

describe("validateRatchetTree leaf node signatures", () => {
  test("bounds concurrent checks and verifies every leaf", async () => {
    const impl = await getCiphersuiteImpl(cipherSuiteName)
    const { ratchetTree, groupContext } = await buildGroup(impl, 32, 32)
    let active = 0
    let peak = 0
    let checks = 0
    const measured = {
      ...impl,
      signature: {
        ...impl.signature,
        async verify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) {
          checks++
          active++
          peak = Math.max(peak, active)
          try {
            return await impl.signature.verify(publicKey, message, signature)
          } finally {
            active--
          }
        },
      },
    }
    const error = await validateRatchetTree(
      ratchetTree,
      groupContext,
      defaultLifetimeConfig,
      unsafeTestingAuthenticationService,
      groupContext.treeHash,
      measured,
    )
    expect(error).toBeUndefined()
    expect(checks).toBe(32)
    expect(active).toBe(0)
    expect(peak).toBeGreaterThan(1)
    expect(peak).toBeLessThanOrEqual(16)
  })

  async function treeWithBadSignature(impl: CiphersuiteImpl, leaf: number) {
    const size = leaf < 8 ? 8 : 32
    const state = await buildGroup(impl, size, size)
    const tree = state.ratchetTree.slice()
    const node = tree[leaf * 2]
    if (node?.nodeType !== nodeTypes.leaf) throw new Error("Expected leaf node")
    const signature = node.leaf.signature.slice()
    signature[0]! ^= 0x01
    tree[leaf * 2] = { ...node, leaf: { ...node.leaf, signature } }
    return { state, tree }
  }

  test.concurrent.each([0, 3, 7, 16, 31])("rejects a tree whose leaf %i has a bad signature", async (leaf) => {
    const impl = await getCiphersuiteImpl(cipherSuiteName)
    const { state, tree } = await treeWithBadSignature(impl, leaf)

    const error = await validateRatchetTree(
      tree,
      state.groupContext,
      defaultLifetimeConfig,
      unsafeTestingAuthenticationService,
      await treeHashRoot(tree, impl.hash),
      impl,
    )

    expect(error).toEqual(new CryptoVerificationError("Could not verify leaf node signature"))
  })

  test("accepts the same tree without the change", async () => {
    const impl = await getCiphersuiteImpl(cipherSuiteName)
    const { ratchetTree, groupContext } = await buildGroup(impl, 8, 8)

    const error = await validateRatchetTree(
      ratchetTree,
      groupContext,
      defaultLifetimeConfig,
      unsafeTestingAuthenticationService,
      await treeHashRoot(ratchetTree, impl.hash),
      impl,
    )

    expect(error).toBeUndefined()
  })
})
