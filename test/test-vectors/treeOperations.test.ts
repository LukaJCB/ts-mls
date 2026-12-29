import type { ExpectStatic } from "vitest"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import {
  ratchetTreeDecoder,
  ratchetTreeEncoder,
  RatchetTree,
  addLeafNodeMutable,
  updateLeafNodeMutable,
  removeLeafNodeMutable,
} from "../../src/ratchetTree.js"
import { encode } from "../../src/codec/tlsEncoder.js"
import { hexToBytes } from "@noble/ciphers/utils.js"
import json from "../../test_vectors/tree-operations.json"
import { proposalDecoder, isDefaultProposal, Proposal } from "../../src/proposal.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { treeHashRoot } from "../../src/treeHash.js"
import { leafToNodeIndex, toLeafIndex } from "../../src/treemath.js"
import { defaultCryptoProvider } from "../../src/index.js"

test.concurrent.for(json.map((x, index) => [index, x] as const))(
  `tree-operations test vectors %i`,
  async ([_index, x], { expect }) => {
    const impl = await defaultCryptoProvider.getCiphersuiteImpl(x.cipher_suite)
    await treeOperationsTest(x, impl, expect)
  },
)

type TreeOperationData = {
  proposal: string
  proposal_sender: number
  tree_after: string
  tree_before: string
  tree_hash_after: string
  tree_hash_before: string
}

async function treeOperationsTest(data: TreeOperationData, impl: CiphersuiteImpl, expect: ExpectStatic) {
  const tree = ratchetTreeDecoder(hexToBytes(data.tree_before), 0)

  if (tree === undefined) throw new Error("could not decode tree")

  const hash = await treeHashRoot(tree[0], impl.hash)
  expect(hash).toStrictEqual(hexToBytes(data.tree_hash_before))

  const proposal = proposalDecoder(hexToBytes(data.proposal), 0)
  if (proposal === undefined) throw new Error("could not decode proposal")

  const treeAfter = applyProposal(proposal[0], tree[0], data)

  if (treeAfter === undefined) throw new Error("Could not apply proposal: " + proposal[0].proposalType)

  expect(encode(ratchetTreeEncoder, treeAfter)).toStrictEqual(hexToBytes(data.tree_after))

  const hashAfter = await treeHashRoot(treeAfter, impl.hash)
  expect(hashAfter).toStrictEqual(hexToBytes(data.tree_hash_after))
}

function applyProposal(proposal: Proposal, tree: RatchetTree, data: TreeOperationData) {
  if (!isDefaultProposal(proposal)) return tree

  const mutableTree = tree.slice()

  switch (proposal.proposalType) {
    case defaultProposalTypes.add:
      addLeafNodeMutable(mutableTree, proposal.add.keyPackage.leafNode)
      return mutableTree
    case defaultProposalTypes.update:
      updateLeafNodeMutable(mutableTree, proposal.update.leafNode, leafToNodeIndex(toLeafIndex(data.proposal_sender)))
      return mutableTree
    case defaultProposalTypes.remove:
      removeLeafNodeMutable(mutableTree, toLeafIndex(proposal.remove.removed))
      return mutableTree
    case defaultProposalTypes.psk:
    case defaultProposalTypes.reinit:
    case defaultProposalTypes.external_init:
    case defaultProposalTypes.group_context_extensions:
      return tree
  }
}
