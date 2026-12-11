import { AuthenticationService, CredentialWithKey } from "./authenticationService.js"
import { CiphersuiteImpl } from "./crypto/ciphersuite.js"
import { defaultExtensionTypes } from "./defaultExtensionType.js"
import { defaultProposalTypes } from "./defaultProposalType.js"

import { GroupContextExtension, findExtension } from "./extension.js"
import { GroupContext } from "./groupContext.js"
import { leafNodeSources } from "./leafNodeSource.js"
import { LifetimeConfig } from "./lifetimeConfig.js"
import { MlsError, ValidationError, InternalError, CryptoVerificationError, UsageError } from "./mlsError.js"
import { nodeTypes } from "./nodeType.js"
import { verifyParentHashes } from "./parentHash.js"
import { Proposal, Reinit } from "./proposal.js"
import { RatchetTree } from "./ratchetTree.js"
import { TreeHashCache, treeHashRoot } from "./treeHash.js"
import {
  nodeToLeafIndex,
  toNodeIndex,
  isLeaf,
  toLeafIndex,
  directPath,
  leafToNodeIndex,
  leafWidth,
} from "./treemath.js"
import { bytesToBase64 } from "./util/byteArray.js"
import { constantTimeEqual } from "./util/constantTimeCompare.js"
import { addBatchBuilder, finalizeBatchBuilder, initBatchBuilder } from "./util/batchBuilder.js"
import { chunk } from "./util/array.js"
import { validateLeafNodeKeyPackage, validateLeafNodeUpdateOrCommit } from "./validationStructural.js"
import { appDataUpdateProposalType } from "./appDataUpdate.js"
import { appDataDictionaryExtensionType } from "./appDataDictionary.js"

export async function validateExternalSenders(
  extensions: GroupContextExtension[],
  authService: AuthenticationService,
): Promise<MlsError | undefined> {
  const externalSenders = findExtension(defaultExtensionTypes.external_senders, extensions)
  if (externalSenders !== undefined) {
    const validCredential = await authService.validateCredentialBatch(chunk(externalSenders, authService.batchSize))

    if (validCredential.kind === "error")
      return new ValidationError(`Could not validate external credential: ${validCredential.error}`)
  }
}

/**
 * Validates entire ratchetTree, as instructed by section 12.4.3.1:
 * Verify that the tree hash of the ratchet tree matches the tree_hash field in GroupInfo.
 * For each non-empty parent node, verify that it is "parent-hash valid", as described in Section 7.9.2.
 * For each non-empty leaf node, validate the LeafNode as described in Section 7.3.
 * For each non-empty parent node and each entry in the node's unmerged_leaves field:
 *    Verify that the entry represents a non-blank leaf node that is a descendant of the parent node.
 *    Verify that every non-blank intermediate node between the leaf node and the parent node also has an entry for the leaf node in its unmerged_leaves.
 *    Verify that the encryption key in the parent node does not appear in any other node of the tree.
 */
export async function validateRatchetTree(
  tree: RatchetTree,
  groupContext: GroupContext,
  config: LifetimeConfig,
  authService: AuthenticationService,
  treeHash: Uint8Array,
  cs: CiphersuiteImpl,
  mutableTreeHashCache?: TreeHashCache,
): Promise<MlsError | undefined> {
  const cache = mutableTreeHashCache ?? []
  const hpkeKeys = new Set<string>()
  const signatureKeys = new Set<string>()
  const credentialTypes = new Set<number>()
  let commonCredentialTypes: Set<number> | undefined

  const requiredCapabilities = findExtension(defaultExtensionTypes.required_capabilities, groupContext.extensions)

  if (authService.batchSize < 1) {
    return new UsageError("batchSize should not be less than 1")
  }

  const batchBuilder = initBatchBuilder<CredentialWithKey>(authService.batchSize)

  for (const [i, n] of tree.entries()) {
    const nodeIndex = toNodeIndex(i)
    if (n?.nodeType === nodeTypes.leaf) {
      if (!isLeaf(nodeIndex)) return new ValidationError("Received Ratchet Tree is not structurally sound")

      const hpkeKey = bytesToBase64(n.leaf.hpkePublicKey)
      if (hpkeKeys.has(hpkeKey)) return new ValidationError("hpke keys not unique")
      else hpkeKeys.add(hpkeKey)

      const signatureKey = bytesToBase64(n.leaf.signaturePublicKey)
      if (signatureKeys.has(signatureKey)) return new ValidationError("signature keys not unique")
      else signatureKeys.add(signatureKey)

      credentialTypes.add(n.leaf.credential.credentialType)

      const supported = n.leaf.capabilities.credentials
      if (commonCredentialTypes === undefined) {
        commonCredentialTypes = new Set(supported)
      } else {
        for (const type of commonCredentialTypes) {
          if (!supported.includes(type)) commonCredentialTypes.delete(type)
        }
      }

      const err =
        n.leaf.leafNodeSource === leafNodeSources.key_package
          ? await validateLeafNodeKeyPackage(n.leaf, requiredCapabilities, false, config, cs.signature)
          : await validateLeafNodeUpdateOrCommit(
              n.leaf,
              nodeToLeafIndex(nodeIndex),
              requiredCapabilities,
              groupContext,
              cs.signature,
            )

      if (err !== undefined) return err

      addBatchBuilder(batchBuilder, { credential: n.leaf.credential, signaturePublicKey: n.leaf.signaturePublicKey })
    } else if (n?.nodeType === nodeTypes.parent) {
      if (isLeaf(nodeIndex)) return new ValidationError("Received Ratchet Tree is not structurally sound")

      const hpkeKey = bytesToBase64(n.parent.hpkePublicKey)
      if (hpkeKeys.has(hpkeKey)) return new ValidationError("hpke keys not unique")
      else hpkeKeys.add(hpkeKey)

      for (const unmergedLeaf of n.parent.unmergedLeaves) {
        if (!Number.isInteger(unmergedLeaf) || unmergedLeaf < 0 || unmergedLeaf >= leafWidth(tree.length))
          return new ValidationError("Unmerged leaf index out of range")
        const leafIndex = toLeafIndex(unmergedLeaf)
        const dp = directPath(leafToNodeIndex(leafIndex), leafWidth(tree.length))
        const nodeIndex = leafToNodeIndex(leafIndex)
        if (tree[nodeIndex]?.nodeType !== nodeTypes.leaf || !dp.includes(toNodeIndex(i)))
          return new ValidationError("Unmerged leaf did not represent a non-blank descendant leaf node")

        for (const parentIdx of dp) {
          if (parentIdx === toNodeIndex(i)) break
          const dpNode = tree[parentIdx]

          if (dpNode !== undefined) {
            if (dpNode.nodeType !== nodeTypes.parent) return new InternalError("Expected parent node")

            if (!dpNode.parent.unmergedLeaves.includes(unmergedLeaf))
              return new ValidationError("non-blank intermediate node must list leaf node in its unmerged_leaves")
          }
        }
      }
    }
  }

  const batches = finalizeBatchBuilder(batchBuilder)

  const authResult = await authService.validateCredentialBatch(batches)

  if (authResult.kind === "error") {
    return new ValidationError(`Could not validate credentials: ${authResult.error}`)
  }

  if (commonCredentialTypes === undefined || !isSubsetOf(credentialTypes, commonCredentialTypes)) {
    return new ValidationError("LeafNode has credential that is not supported by member of the group")
  }

  const parentHashesVerified = await verifyParentHashes(tree, cs.hash, cache)

  if (!parentHashesVerified) return new CryptoVerificationError("Unable to verify parent hash")

  if (!constantTimeEqual(treeHash, await treeHashRoot(tree, cs.hash, cache)))
    return new ValidationError("Unable to verify tree hash")
}

function isSubsetOf<T>(values: ReadonlySet<T>, allowed: ReadonlySet<T>): boolean {
  if (values.size > allowed.size) return false

  for (const value of values) {
    if (!allowed.has(value)) return false
  }
  return true
}

export function throwIfDefined(err: MlsError | undefined): void {
  if (err !== undefined) throw err
}

export function validateReinit(reinit: Reinit, gc: GroupContext): ValidationError | undefined {
  if (reinit.version < gc.version)
    return new ValidationError("A ReInit proposal cannot use a version less than the version for the current group")
}

export function validateAppDataUpdateProposals(
  allProposals: readonly { proposal: Proposal }[],
  gceExtensions: GroupContextExtension[] | undefined,
  currentExtensions: GroupContextExtension[],
): ValidationError | undefined {
  const proposalTypes = allProposals.map(({ proposal }) => proposal.proposalType)
  const firstAppDataUpdate = proposalTypes.indexOf(appDataUpdateProposalType)

  // AppDataUpdate proposals are processed after all other proposals, so they must
  // appear after a GroupContextExtensions proposal in the proposal list
  if (firstAppDataUpdate !== -1) {
    const lastGroupContextExtensions = proposalTypes.lastIndexOf(defaultProposalTypes.group_context_extensions)
    if (lastGroupContextExtensions > firstAppDataUpdate)
      return new ValidationError("AppDataUpdate proposals must appear after a GroupContextExtensions proposal")
  }

  // When required_capabilities includes the AppDataUpdate proposal type, a
  // GroupContextExtensions proposal must not add, remove, or modify the
  // app_data_dictionary extension. The dictionary is protected when either the
  // current group context or the proposed extensions require the AppDataUpdate
  // proposal type, so the protection cannot be bypassed by simultaneously
  // dropping the capability and modifying the dictionary
  if (gceExtensions !== undefined) {
    const requiresAppDataUpdate = (extensions: GroupContextExtension[]) =>
      findExtension(defaultExtensionTypes.required_capabilities, extensions)?.proposalTypes.includes(
        appDataUpdateProposalType,
      ) === true

    if (requiresAppDataUpdate(currentExtensions) || requiresAppDataUpdate(gceExtensions)) {
      const currentDictionary = currentExtensions.find(
        (e) => e.extensionType === appDataDictionaryExtensionType,
      )?.extensionData
      const proposedDictionary = gceExtensions.find(
        (e) => e.extensionType === appDataDictionaryExtensionType,
      )?.extensionData

      const dictionaryUnchanged =
        currentDictionary === undefined
          ? proposedDictionary === undefined
          : proposedDictionary !== undefined &&
            constantTimeEqual(currentDictionary as Uint8Array, proposedDictionary as Uint8Array)

      if (!dictionaryUnchanged)
        return new ValidationError(
          "GroupContextExtensions proposal cannot modify the app_data_dictionary extension when required capabilities include the AppDataUpdate proposal type",
        )
    }
  }
}
