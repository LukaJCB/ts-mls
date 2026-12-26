import { uint32Encoder, uint32Decoder } from "./codec/number.js"
import { optionalEncoder, optionalDecoder } from "./codec/optional.js"
import { Decoder, mapDecoders, flatMapDecoder } from "./codec/tlsDecoder.js"
import { Encoder, contramapBufferEncoders, encode } from "./codec/tlsEncoder.js"
import { varLenDataEncoder, varLenDataDecoder } from "./codec/variableLength.js"
import { Hash } from "./crypto/hash.js"
import { LeafNode, leafNodeEncoder, leafNodeDecoder } from "./leafNode.js"
import { InternalError } from "./mlsError.js"
import { nodeTypeDecoder, nodeTypeEncoder, nodeTypes } from "./nodeType.js"
import { ParentNode, parentNodeEncoder, parentNodeDecoder } from "./parentNode.js"
import { RatchetTree } from "./ratchetTree.js"
import {
  rootFromNodeWidth,
  isLeaf,
  nodeToLeafIndex,
  left,
  right,
  NodeIndex,
  LeafIndex,
  leafToNodeIndex,
  directPath,
  leafWidth,
} from "./treemath.js"

type TreeHashInput = LeafNodeHashInput | ParentNodeHashInput
type LeafNodeHashInput = {
  nodeType: typeof nodeTypes.leaf
  leafIndex: number
  leafNode: LeafNode | undefined
}
type ParentNodeHashInput = {
  nodeType: typeof nodeTypes.parent
  parentNode: ParentNode | undefined
  leftHash: Uint8Array
  rightHash: Uint8Array
}

const leafNodeHashInputEncoder: Encoder<LeafNodeHashInput> = contramapBufferEncoders(
  [nodeTypeEncoder, uint32Encoder, optionalEncoder(leafNodeEncoder)],
  (input) => [input.nodeType, input.leafIndex, input.leafNode] as const,
)

const leafNodeHashInputDecoder: Decoder<LeafNodeHashInput> = mapDecoders(
  [uint32Decoder, optionalDecoder(leafNodeDecoder)],
  (leafIndex, leafNode) => ({
    nodeType: nodeTypes.leaf,
    leafIndex,
    leafNode,
  }),
)

const parentNodeHashInputEncoder: Encoder<ParentNodeHashInput> = contramapBufferEncoders(
  [nodeTypeEncoder, optionalEncoder(parentNodeEncoder), varLenDataEncoder, varLenDataEncoder],
  (input) => [input.nodeType, input.parentNode, input.leftHash, input.rightHash] as const,
)

const parentNodeHashInputDecoder: Decoder<ParentNodeHashInput> = mapDecoders(
  [optionalDecoder(parentNodeDecoder), varLenDataDecoder, varLenDataDecoder],
  (parentNode, leftHash, rightHash) => ({
    nodeType: nodeTypes.parent,
    parentNode,
    leftHash,
    rightHash,
  }),
)

export const treeHashInputEncoder: Encoder<TreeHashInput> = (input) => {
  switch (input.nodeType) {
    case nodeTypes.leaf:
      return leafNodeHashInputEncoder(input)
    case nodeTypes.parent:
      return parentNodeHashInputEncoder(input)
  }
}

export const treeHashInputDecoder: Decoder<TreeHashInput> = flatMapDecoder(
  nodeTypeDecoder,
  (nodeType): Decoder<TreeHashInput> => {
    switch (nodeType) {
      case nodeTypes.leaf:
        return leafNodeHashInputDecoder
      case nodeTypes.parent:
        return parentNodeHashInputDecoder
    }
  },
)

/** @public */
export type TreeHashCache = (Uint8Array | undefined)[]

export async function treeHashRoot(
  tree: RatchetTree,
  h: Hash,
  mutableTreeHashCache?: TreeHashCache,
): Promise<Uint8Array> {
  return treeHash(tree, rootFromNodeWidth(tree.length), h, mutableTreeHashCache)
}

export async function treeHash(
  tree: RatchetTree,
  subtreeIndex: NodeIndex,
  h: Hash,
  mutableTreeHashCache?: TreeHashCache,
): Promise<Uint8Array> {
  if (mutableTreeHashCache !== undefined) {
    const cached = mutableTreeHashCache[subtreeIndex]
    if (cached !== undefined) return cached
  }

  let result: Uint8Array
  if (isLeaf(subtreeIndex)) {
    const leafNode = tree[subtreeIndex]
    if (leafNode?.nodeType === nodeTypes.parent) throw new InternalError("Somehow found parent node in leaf position")
    const input = encode(leafNodeHashInputEncoder, {
      nodeType: nodeTypes.leaf,
      leafIndex: nodeToLeafIndex(subtreeIndex),
      leafNode: leafNode?.leaf,
    })
    result = await h.digest(input)
  } else {
    const parentNode = tree[subtreeIndex]
    if (parentNode?.nodeType === nodeTypes.leaf) throw new InternalError("Somehow found leaf node in parent position")
    const leftHash = await treeHash(tree, left(subtreeIndex), h, mutableTreeHashCache)
    const rightHash = await treeHash(tree, right(subtreeIndex), h, mutableTreeHashCache)
    const input = {
      nodeType: nodeTypes.parent,
      parentNode: parentNode?.parent,
      leftHash: leftHash,
      rightHash: rightHash,
    } as const

    result = await h.digest(encode(parentNodeHashInputEncoder, input))
  }

  if (mutableTreeHashCache !== undefined) mutableTreeHashCache[subtreeIndex] = result
  return result
}

/**
 * Computes the tree hash of the subtree at `subtreeIndex` as if the leaves in `removedLeaves` were blank and removed
 * from every unmerged_leaves list. This is the same value as `treeHash(removeLeaves(tree, removedLeaves), subtreeIndex, h)`,
 * the "original sibling tree hash" of RFC 9420 section 7.9.2.
 *
 * Subtrees that contain none of the removed leaves are unchanged, so their hashes come from `mutableTreeHashCache`.
 * Only the nodes on the paths from the removed leaves up to `subtreeIndex` are hashed again. Those results are not
 * cached, since they do not describe the actual tree.
 */
export async function treeHashWithoutLeaves(
  tree: RatchetTree,
  subtreeIndex: NodeIndex,
  removedLeaves: LeafIndex[],
  h: Hash,
  mutableTreeHashCache: TreeHashCache,
): Promise<Uint8Array> {
  const removed = new Set<number>(removedLeaves)
  const affectedNodes = new Set<NodeIndex>()
  const width = leafWidth(tree.length)
  for (const leaf of removedLeaves) {
    const nodeIndex = leafToNodeIndex(leaf)
    if (affectedNodes.has(nodeIndex)) continue
    affectedNodes.add(nodeIndex)
    for (const ancestor of directPath(nodeIndex, width)) {
      if (affectedNodes.has(ancestor)) break
      affectedNodes.add(ancestor)
    }
  }

  async function hash(nodeIndex: NodeIndex): Promise<Uint8Array> {
    if (!affectedNodes.has(nodeIndex)) return treeHash(tree, nodeIndex, h, mutableTreeHashCache)

    if (isLeaf(nodeIndex)) {
      return h.digest(
        encode(leafNodeHashInputEncoder, {
          nodeType: nodeTypes.leaf,
          leafIndex: nodeToLeafIndex(nodeIndex),
          leafNode: undefined,
        }),
      )
    }

    const parentNode = tree[nodeIndex]
    if (parentNode?.nodeType === nodeTypes.leaf) throw new InternalError("Somehow found leaf node in parent position")
    const leftHash = await hash(left(nodeIndex))
    const rightHash = await hash(right(nodeIndex))
    return h.digest(
      encode(parentNodeHashInputEncoder, {
        nodeType: nodeTypes.parent,
        parentNode:
          parentNode === undefined
            ? undefined
            : {
                ...parentNode.parent,
                unmergedLeaves: parentNode.parent.unmergedLeaves.filter((l) => !removed.has(l)),
              },
        leftHash,
        rightHash,
      }),
    )
  }

  return hash(subtreeIndex)
}
