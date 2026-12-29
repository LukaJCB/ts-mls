import type { ExpectStatic } from "vitest"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { ratchetTreeDecoder, getHpkePublicKey, RatchetTree } from "../../src/ratchetTree.js"
import { hexToBytes } from "@noble/ciphers/utils.js"
import json from "../../test_vectors/treekem.json"
import { applyUpdatePath, createUpdatePath, updatePathDecoder, UpdatePath } from "../../src/updatePath.js"
import { GroupContext } from "../../src/groupContext.js"
import { treeHashRoot } from "../../src/treeHash.js"
import { deriveSecret } from "../../src/crypto/kdf.js"
import { leafToNodeIndex, toLeafIndex } from "../../src/treemath.js"
import { applyUpdatePathSecret } from "../../src/createCommit.js"
import { getCommitSecret } from "../../src/pathSecrets.js"
import { PrivateKeyPath, toPrivateKeyPath } from "../../src/privateKeyPath.js"
import { PathSecrets } from "../../src/pathSecrets.js"
import { hpkeKeysMatch } from "../crypto/keyMatch.js"
import { protocolVersions } from "../../src/protocolVersion.js"
import { nodeTypes } from "../../src/nodeType.js"
import { defaultCryptoProvider } from "../../src/index.js"

test.concurrent.for(json.map((x, index) => [index, x] as const))(
  `treekem test vectors %i`,
  { timeout: 20000 },
  async ([_index, x], { expect }) => {
    const impl = await defaultCryptoProvider.getCiphersuiteImpl(x.cipher_suite)
    await treekemTest(x, impl, expect)
  },
)

interface TreeKEMState {
  cipher_suite: number
  confirmed_transcript_hash: string
  epoch: number
  group_id: string
  leaves_private: LeafPrivateState[]
  ratchet_tree: string
  update_paths: UpdatePathState[]
}
interface LeafPrivateState {
  encryption_priv: string
  signature_priv: string
  index: number
  path_secrets: PathSecretState[]
}

interface PathSecretState {
  node: number
  path_secret: string
}

interface UpdatePathState {
  sender: number
  commit_secret: string
  path_secrets: (string | null)[]
  tree_hash_after: string
  update_path: string
}

async function treekemTest(data: TreeKEMState, impl: CiphersuiteImpl, expect: ExpectStatic) {
  const tree = ratchetTreeDecoder(hexToBytes(data.ratchet_tree), 0)

  if (tree === undefined) throw new Error("could not decode tree")

  const th = await treeHashRoot(tree[0], impl.hash)

  const gc: GroupContext = {
    version: protocolVersions.mls10,
    cipherSuite: data.cipher_suite,
    groupId: hexToBytes(data.group_id),
    epoch: BigInt(data.epoch),
    treeHash: th,
    confirmedTranscriptHash: hexToBytes(data.confirmed_transcript_hash),
    extensions: [],
  }

  const privatePaths = await getPrivatePaths(data, impl, tree[0])

  await testTreeKeys(data, tree, impl, expect)

  for (const path of data.update_paths) {
    const updatePath = updatePathDecoder(hexToBytes(path.update_path), 0)

    if (updatePath === undefined) throw new Error("could not decode updatepath")

    const mutableTree = tree[0].slice()

    await applyUpdatePath(mutableTree, toLeafIndex(path.sender), updatePath[0], impl.hash, [])

    const th = await treeHashRoot(mutableTree, impl.hash)

    expect(th).toStrictEqual(hexToBytes(path.tree_hash_after))

    const updatedGroupContext = { ...gc, treeHash: th }

    const senderLeafState = data.leaves_private.find((lp) => lp.index === path.sender)
    if (senderLeafState === undefined) {
      throw new Error("Could not find leaf for sender")
    }
    const [t, newUpdatePath, newSecrets] = await createUpdatePath(
      mutableTree,
      toLeafIndex(path.sender),
      updatedGroupContext,
      hexToBytes(senderLeafState.signature_priv),
      impl,
      [],
      [],
    )

    const rootSecret = newSecrets.slice().pop()!
    const newCommitSecret = await deriveSecret(rootSecret.secret, "path", impl.kdf)
    const newGroupContext = { ...gc, treeHash: await treeHashRoot(t, impl.hash), epoch: gc.epoch + 1n }

    for (const pp of privatePaths) {
      if (pp.leafIndex === path.sender) {
        expect(path.path_secrets[pp.leafIndex]).toBeNull()
      } else {
        await testCommitSecret(tree, pp, path, updatedGroupContext, updatePath[0], impl, expect)

        await testNewUpdatePath(tree, pp, path, newGroupContext, newUpdatePath, impl, newCommitSecret, expect)
      }
    }
  }
}

async function testNewUpdatePath(
  tree: [RatchetTree, number],
  pp: PrivateKeyPath,
  path: UpdatePathState,
  newGroupContext: GroupContext,
  newUpdatePath: UpdatePath,
  impl: CiphersuiteImpl,
  newCommitSecret: Uint8Array,
  expect: ExpectStatic,
) {
  const secret = await applyUpdatePathSecret(
    tree[0],
    pp,
    toLeafIndex(path.sender),
    newGroupContext,
    newUpdatePath,
    [],
    impl,
  )

  const commitSecret = await getCommitSecret(tree[0], secret.nodeIndex, secret.pathSecret, impl.kdf)

  expect(commitSecret).toStrictEqual(newCommitSecret)
}

async function testCommitSecret(
  tree: [RatchetTree, number],
  pp: PrivateKeyPath,
  path: UpdatePathState,
  updatedGroupContext: GroupContext,
  updatePath: UpdatePath,
  impl: CiphersuiteImpl,
  expect: ExpectStatic,
) {
  const privateP = await applyUpdatePathSecret(
    tree[0],
    pp,
    toLeafIndex(path.sender),
    updatedGroupContext,
    updatePath,
    [],
    impl,
  )

  expect(privateP.pathSecret).toStrictEqual(hexToBytes(path.path_secrets[pp.leafIndex]!))

  const commitSecret = await getCommitSecret(tree[0], privateP.nodeIndex, privateP.pathSecret, impl.kdf)

  expect(commitSecret).toStrictEqual(hexToBytes(path.commit_secret))
}

async function getPrivatePaths(
  data: TreeKEMState,
  impl: CiphersuiteImpl,
  tree: RatchetTree,
): Promise<PrivateKeyPath[]> {
  return await Promise.all(
    data.leaves_private.map(async (leaf) => {
      const nodeSecrets: PathSecrets = leaf.path_secrets.reduce(
        (acc, ps) => ({ ...acc, [ps.node]: hexToBytes(ps.path_secret) }),
        {},
      )

      const pks = await toPrivateKeyPath(nodeSecrets, leaf.index, impl, tree)

      return {
        ...pks,
        privateKeys: {
          ...pks.privateKeys,
          [leafToNodeIndex(toLeafIndex(leaf.index))]: hexToBytes(leaf.encryption_priv),
        },
      }
    }),
  )
}

async function testTreeKeys(
  data: TreeKEMState,
  tree: [RatchetTree, number],
  impl: CiphersuiteImpl,
  expect: ExpectStatic,
) {
  for (const leaf of data.leaves_private) {
    const nodeSecrets: PathSecrets = leaf.path_secrets.reduce(
      (acc, ps) => ({ ...acc, [ps.node]: hexToBytes(ps.path_secret) }),
      {},
    )

    const node = tree[0][leafToNodeIndex(toLeafIndex(leaf.index))]
    if (node === undefined || node.nodeType === nodeTypes.parent) throw new Error("No leaf found at leaf index")

    expect(await hpkeKeysMatch(node.leaf.hpkePublicKey, hexToBytes(leaf.encryption_priv), impl.hpke)).toBe(true)

    for (const [nodeIndex, pathSecret] of Object.entries(nodeSecrets)) {
      const s = await deriveSecret(pathSecret, "node", impl.kdf)
      const { publicKey } = await impl.hpke.deriveKeyPair(s)

      const node = tree[0][Number(nodeIndex)]
      if (node === undefined) throw new Error("No node found at node index")

      expect(getHpkePublicKey(node)).toStrictEqual(await impl.hpke.exportPublicKey(publicKey))
    }
  }
}
