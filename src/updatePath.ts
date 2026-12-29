import { Decoder, mapDecoders } from "./codec/tlsDecoder.js"
import { contramapBufferEncoders, Encoder, encode } from "./codec/tlsEncoder.js"
import { varLenDataDecoder, varLenTypeDecoder, varLenDataEncoder, varLenTypeEncoder } from "./codec/variableLength.js"
import { CiphersuiteImpl } from "./crypto/ciphersuite.js"
import { Hash } from "./crypto/hash.js"
import { encryptWithLabel, PrivateKey } from "./crypto/hpke.js"
import { deriveSecret } from "./crypto/kdf.js"
import { groupContextEncoder, GroupContext } from "./groupContext.js"
import {
  leafNodeCommitDecoder,
  leafNodeEncoder,
  LeafNodeCommit,
  LeafNodeTBSCommit,
  signLeafNodeCommit,
} from "./leafNode.js"
import { leafNodeSources } from "./leafNodeSource.js"
import { calculateParentHash } from "./parentHash.js"
import { filteredDirectPathAndCopathResolution, getHpkePublicKey, Node, RatchetTree } from "./ratchetTree.js"
import { nodeTypes } from "./nodeType.js"
import { treeHashRoot, TreeHashCache } from "./treeHash.js"
import { directPath, isAncestor, LeafIndex, leafToNodeIndex, leafWidth, NodeIndex, toNodeIndex } from "./treemath.js"
import { constantTimeEqual } from "./util/constantTimeCompare.js"
import { bytesToBase64 } from "./util/byteArray.js"
import { hpkeCiphertextDecoder, hpkeCiphertextEncoder, HPKECiphertext } from "./hpkeCiphertext.js"
import { InternalError, ValidationError } from "./mlsError.js"
import { LeafNodePatch } from "./leafNodePatch.js"
import { defaultMaxConcurrentCryptoOperations, mapWithConcurrency } from "./util/cryptoConcurrency.js"
import { capabilitiesWithLeafNodeGrease } from "./grease.js"

/** @public */
export interface UpdatePathNode {
  hpkePublicKey: Uint8Array
  encryptedPathSecret: HPKECiphertext[]
}

export const updatePathNodeEncoder: Encoder<UpdatePathNode> = contramapBufferEncoders(
  [varLenDataEncoder, varLenTypeEncoder(hpkeCiphertextEncoder)],
  (node) => [node.hpkePublicKey, node.encryptedPathSecret] as const,
)

export const updatePathNodeDecoder: Decoder<UpdatePathNode> = mapDecoders(
  [varLenDataDecoder, varLenTypeDecoder(hpkeCiphertextDecoder)],
  (hpkePublicKey, encryptedPathSecret) => ({ hpkePublicKey, encryptedPathSecret }),
)

/** @public */
export interface UpdatePath {
  leafNode: LeafNodeCommit
  nodes: UpdatePathNode[]
}

export const updatePathEncoder: Encoder<UpdatePath> = contramapBufferEncoders(
  [leafNodeEncoder, varLenTypeEncoder(updatePathNodeEncoder)],
  (path) => [path.leafNode, path.nodes] as const,
)

export const updatePathDecoder: Decoder<UpdatePath> = mapDecoders(
  [leafNodeCommitDecoder, varLenTypeDecoder(updatePathNodeDecoder)],
  (leafNode, nodes) => ({ leafNode, nodes }),
)

export interface PathSecret {
  nodeIndex: number
  secret: Uint8Array
  sendTo: number[]
}

export async function createUpdatePath(
  mutableTree: RatchetTree,
  senderLeafIndex: LeafIndex,
  groupContext: GroupContext,
  signaturePrivateKey: Uint8Array,
  cs: CiphersuiteImpl,
  mutableTreeHashCache: TreeHashCache,
  excludeNodes: NodeIndex[],
  patch?: LeafNodePatch,
  maxConcurrentCryptoOperations = defaultMaxConcurrentCryptoOperations,
): Promise<[RatchetTree, UpdatePath, PathSecret[], PrivateKey, Uint8Array, Uint8Array]> {
  const originalLeafNode = mutableTree[leafToNodeIndex(senderLeafIndex)]
  if (originalLeafNode === undefined || originalLeafNode.nodeType === nodeTypes.parent)
    throw new InternalError("Expected non-blank leaf node")

  const pathSecret = cs.rng.randomBytes(cs.kdf.size)

  const leafNodeSecret = await deriveSecret(pathSecret, "node", cs.kdf)
  const leafKeypair = await cs.hpke.deriveKeyPair(leafNodeSecret)

  const fdp = filteredDirectPathAndCopathResolution(senderLeafIndex, mutableTree)

  blankStructuralDirectPath(mutableTree, senderLeafIndex)

  const excludeSet = new Set(excludeNodes)
  const ps: PathSecret[] = await applyInitialTreeUpdate(fdp, pathSecret, senderLeafIndex, mutableTree, cs, excludeSet)

  await insertParentHashes(fdp, mutableTree, cs, mutableTreeHashCache)

  const leafParentHash = await calculateParentHash(
    mutableTree,
    leafToNodeIndex(senderLeafIndex),
    cs.hash,
    mutableTreeHashCache,
  )

  const extensions = patch?.extensions ?? originalLeafNode.leaf.extensions
  const updatedLeafNodeTbs: LeafNodeTBSCommit = {
    leafNodeSource: leafNodeSources.commit,
    hpkePublicKey: await cs.hpke.exportPublicKey(leafKeypair.publicKey),
    extensions,
    capabilities: capabilitiesWithLeafNodeGrease(patch?.capabilities ?? originalLeafNode.leaf.capabilities, extensions),
    credential: patch?.credential ?? originalLeafNode.leaf.credential,
    signaturePublicKey: patch?.signatureKeyPair?.publicKey ?? originalLeafNode.leaf.signaturePublicKey,
    parentHash: leafParentHash[0],
    groupId: groupContext.groupId,
    leafIndex: senderLeafIndex,
  }

  const signKey = patch?.signatureKeyPair?.signKey ?? signaturePrivateKey

  const updatedLeafNode = await signLeafNodeCommit(updatedLeafNodeTbs, signKey, cs.signature)

  //when creating an updatepath we can't blank the nodes until after we have encrypted the new path secrets, otherwise the old values will be GC'd
  mutableTree[leafToNodeIndex(senderLeafIndex)] = {
    nodeType: nodeTypes.leaf,
    leaf: updatedLeafNode,
  }

  const updatedTreeHash = await treeHashRoot(mutableTree, cs.hash, mutableTreeHashCache)

  const updatedGroupContext: GroupContext = {
    ...groupContext,
    treeHash: updatedTreeHash,
    epoch: groupContext.epoch + 1n,
  }

  const commitSecret = await deriveSecret(ps[0]!.secret, "path", cs.kdf)

  // we have to remove the leaf secret since we don't send it to anyone
  ps.pop()
  const pathSecrets = ps.reverse()

  const updatePathNodes = await encryptSecretsForPaths(
    mutableTree,
    updatedGroupContext,
    cs,
    pathSecrets,
    maxConcurrentCryptoOperations,
  )

  const updatePath: UpdatePath = { leafNode: updatedLeafNode, nodes: updatePathNodes }

  return [mutableTree, updatePath, pathSecrets, leafKeypair.privateKey, updatedTreeHash, commitSecret] as const
}

async function encryptSecretsForPaths(
  updatedTree: RatchetTree,
  updatedGroupContext: GroupContext,
  cs: CiphersuiteImpl,
  pathSecrets: PathSecret[],
  maxConcurrentCryptoOperations: number,
): Promise<UpdatePathNode[]> {
  const encodedContext = encode(groupContextEncoder, updatedGroupContext)
  // Flatten recipients so one limit covers all path levels, then restore their original grouping.
  const recipients = pathSecrets.flatMap(({ secret, sendTo }) => sendTo.map((nodeIndex) => ({ nodeIndex, secret })))
  const ciphertexts = await mapWithConcurrency(
    recipients,
    maxConcurrentCryptoOperations,
    async ({ nodeIndex, secret }) => {
      const { ct, enc } = await encryptWithLabel(
        await cs.hpke.importPublicKey(getHpkePublicKey(updatedTree[nodeIndex]!)),
        "UpdatePathNode",
        encodedContext,
        secret,
        cs.hpke,
      )
      return { ciphertext: ct, kemOutput: enc }
    },
  )
  let offset = 0
  return pathSecrets.map(({ nodeIndex, sendTo }) => {
    const encryptedPathSecret = ciphertexts.slice(offset, offset + sendTo.length)
    offset += sendTo.length
    return { hpkePublicKey: getHpkePublicKey(updatedTree[nodeIndex]!), encryptedPathSecret }
  })
}

function blankStructuralDirectPath(mutableTree: RatchetTree, senderLeafIndex: LeafIndex): void {
  const dp = directPath(leafToNodeIndex(senderLeafIndex), leafWidth(mutableTree.length))
  for (const nodeIndex of dp) {
    mutableTree[nodeIndex] = undefined
  }
}

async function insertParentHashes(
  fdp: { resolution: NodeIndex[]; nodeIndex: NodeIndex }[],
  mutableTree: RatchetTree,
  cs: CiphersuiteImpl,
  mutableTreeHashCache: TreeHashCache,
): Promise<void> {
  for (let x = fdp.length - 1; x >= 0; x--) {
    const { nodeIndex } = fdp[x]!
    const parentHash = await calculateParentHash(mutableTree, nodeIndex, cs.hash, mutableTreeHashCache)
    const currentNode = mutableTree[nodeIndex]
    if (currentNode === undefined || currentNode.nodeType === nodeTypes.leaf)
      throw new InternalError("Expected non-blank parent node")
    const updatedNode: Node = {
      nodeType: nodeTypes.parent,
      parent: { ...currentNode.parent, parentHash: parentHash[0] },
    }
    mutableTree[nodeIndex] = updatedNode
  }
}

/**
 * Inserts new public keys from a single secret in the update path and returns the resulting tree along with the secrets along the path
 * Note that the path secrets are returned root to leaf
 */
async function applyInitialTreeUpdate(
  fdp: { resolution: number[]; nodeIndex: number }[],
  pathSecret: Uint8Array,
  senderLeafIndex: LeafIndex,
  mutableTree: RatchetTree,
  cs: CiphersuiteImpl,
  excludeNodes: Set<number> = new Set(),
): Promise<PathSecret[]> {
  let lastPathSecret = { secret: pathSecret, nodeIndex: leafToNodeIndex(senderLeafIndex), sendTo: new Array<number>() }
  const pathSecrets = new Array(lastPathSecret)
  for (const [_i, { nodeIndex, resolution }] of fdp.entries()) {
    const nextPathSecret = await deriveSecret(lastPathSecret.secret, "path", cs.kdf)
    const nextNodeSecret = await deriveSecret(nextPathSecret, "node", cs.kdf)
    const { publicKey } = await cs.hpke.deriveKeyPair(nextNodeSecret)

    mutableTree[nodeIndex] = {
      nodeType: nodeTypes.parent,
      parent: {
        hpkePublicKey: await cs.hpke.exportPublicKey(publicKey),
        parentHash: new Uint8Array(),
        unmergedLeaves: [],
      },
    }

    const sendTo = excludeNodes.size === 0 ? resolution : resolution.filter((i) => !excludeNodes.has(i))
    lastPathSecret = { nodeIndex: toNodeIndex(nodeIndex), secret: nextPathSecret, sendTo }
    pathSecrets.unshift(lastPathSecret)
  }
  return pathSecrets
}

export async function applyUpdatePath(
  mutableTree: RatchetTree,
  senderLeafIndex: LeafIndex,
  path: UpdatePath,
  h: Hash,
  mutableTreeHashCache: TreeHashCache,
  isExternal: boolean = false,
  excludeNodes: NodeIndex[] = [],
): Promise<void> {
  // if this is an external commit, the leaf node did not exist prior
  if (!isExternal) {
    const leafToUpdate = mutableTree[leafToNodeIndex(senderLeafIndex)]

    if (leafToUpdate === undefined || leafToUpdate.nodeType === nodeTypes.parent)
      throw new InternalError("Leaf node not defined or is parent")

    const leafNodePublicKeyNotNew = constantTimeEqual(leafToUpdate.leaf.hpkePublicKey, path.leafNode.hpkePublicKey)

    if (leafNodePublicKeyNotNew)
      throw new ValidationError("Public key in the LeafNode is the same as the committer's current leaf node")
  }

  const parentKeys = new Set<string>()
  for (const treeNode of mutableTree) {
    if (treeNode?.nodeType === nodeTypes.parent) {
      parentKeys.add(bytesToBase64(treeNode.parent.hpkePublicKey))
    }
  }
  const pathNodePublicKeysExistInTree = path.nodes.some((node) => parentKeys.has(bytesToBase64(node.hpkePublicKey)))

  if (pathNodePublicKeysExistInTree)
    throw new ValidationError("Public keys in the UpdatePath may not appear in a node of the new ratchet tree")

  const filteredPath = filteredDirectPathAndCopathResolution(senderLeafIndex, mutableTree)
  if (path.nodes.length !== filteredPath.length) throw new ValidationError("Invalid length of UpdatePath")

  // RFC 9420 Section 7.6: every node must contain exactly one ciphertext per eligible resolution node,
  // including nodes from which this recipient will not decrypt a secret.
  const excludedNodes = new Set(excludeNodes)
  for (const [index, { resolution }] of filteredPath.entries()) {
    let expectedCount = 0
    for (const node of resolution) {
      if (!excludedNodes.has(node)) expectedCount++
    }
    if (path.nodes[index]!.encryptedPathSecret.length !== expectedCount) {
      throw new ValidationError("Encrypted path secret count does not match the copath resolution")
    }
  }
  const reverseFilteredDirectPath = filteredPath.map(({ nodeIndex }) => nodeIndex).reverse()

  blankStructuralDirectPath(mutableTree, senderLeafIndex)

  mutableTree[leafToNodeIndex(senderLeafIndex)] = { nodeType: nodeTypes.leaf, leaf: path.leafNode }

  // need to call .slice here so as not to mutate the original
  const reverseUpdatePath = path.nodes.slice().reverse()

  for (const [level, nodeIndex] of reverseFilteredDirectPath.entries()) {
    const parentHash = await calculateParentHash(mutableTree, nodeIndex, h, mutableTreeHashCache)

    mutableTree[nodeIndex] = {
      nodeType: nodeTypes.parent,
      parent: { hpkePublicKey: reverseUpdatePath[level]!.hpkePublicKey, unmergedLeaves: [], parentHash: parentHash[0] },
    }
  }

  const leafParentHash = await calculateParentHash(
    mutableTree,
    leafToNodeIndex(senderLeafIndex),
    h,
    mutableTreeHashCache,
  )

  if (!constantTimeEqual(leafParentHash[0], path.leafNode.parentHash))
    throw new ValidationError("Parent hash did not match the UpdatePath")
}

export function firstCommonAncestor(tree: RatchetTree, leafIndex: LeafIndex, senderLeafIndex: LeafIndex): NodeIndex {
  const fdp = filteredDirectPathAndCopathResolution(senderLeafIndex, tree)

  for (const { nodeIndex } of fdp) {
    if (isAncestor(leafToNodeIndex(leafIndex), nodeIndex, tree.length)) {
      return nodeIndex
    }
  }

  throw new ValidationError("Could not find common ancestor")
}

export function firstMatchAncestor(
  tree: RatchetTree,
  leafIndex: LeafIndex,
  senderLeafIndex: LeafIndex,
  path: UpdatePath,
): { nodeIndex: NodeIndex; resolution: NodeIndex[]; updateNode: UpdatePathNode | undefined } {
  const fdp = filteredDirectPathAndCopathResolution(senderLeafIndex, tree)

  for (const [n, { nodeIndex, resolution }] of fdp.entries()) {
    if (isAncestor(leafToNodeIndex(leafIndex), nodeIndex, tree.length)) {
      return { nodeIndex, resolution, updateNode: path.nodes[n] }
    }
  }

  throw new ValidationError("Could not find common ancestor")
}
