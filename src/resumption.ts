import { ClientState, createGroup, joinGroupInternal } from "./clientState.js"
import { CreateCommitResult, createCommit, createCommitInternal } from "./createCommit.js"
import { ciphersuites, CiphersuiteName, CiphersuiteImpl } from "./crypto/ciphersuite.js"
import { defaultCryptoProvider } from "./crypto/implementation/default/provider.js"
import { CryptoProvider } from "./crypto/provider.js"
import { GroupContextExtension } from "./extension.js"
import { KeyPackage, PrivateKeyPackage } from "./keyPackage.js"
import { LeafNodePatch } from "./leafNodePatch.js"
import { UsageError, ValidationError } from "./mlsError.js"
import { pskTypes, resumptionPSKUsages, type ResumptionPSKUsageValue, PskId } from "./presharedkey.js"
import { Proposal, ProposalAdd, ProposalPSK } from "./proposal.js"
import { defaultProposalTypes } from "./defaultProposalType.js"
import { protocolVersions, ProtocolVersionName } from "./protocolVersion.js"
import { RatchetTree } from "./ratchetTree.js"
import { Welcome } from "./welcome.js"
import type { MlsContext } from "./mlsContext.js"
import { credentialEquals } from "./credential.js"
import { nodeTypes } from "./nodeType.js"
import { CredentialBatchItem, CredentialWithKey } from "./authenticationService.js"
import { chunk } from "./util/array.js"

function resolveCiphersuiteId(cs: CiphersuiteName | number): number {
  const id = typeof cs === "number" ? cs : ciphersuites[cs]
  if (!Number.isInteger(id) || id < 1 || id > 0xffff) throw new UsageError("Invalid ciphersuite ID")
  return id
}

/** @public */
export async function reinitGroup(params: {
  context: MlsContext
  state: ClientState
  groupId: Uint8Array
  version: ProtocolVersionName
  cipherSuite: CiphersuiteName | number
  extensions?: GroupContextExtension[]
}): Promise<CreateCommitResult> {
  const { context, state, groupId, version, cipherSuite, extensions } = params
  const cs = context.cipherSuite
  const authService = context.authService
  const reinitProposal: Proposal = {
    proposalType: defaultProposalTypes.reinit,
    reinit: {
      groupId,
      version: protocolVersions[version],
      cipherSuite: resolveCiphersuiteId(cipherSuite),
      extensions: extensions ?? [],
    },
  }

  return createCommit({
    context: { ...context, cipherSuite: cs, authService },
    state,
    extraProposals: [reinitProposal],
  })
}

/** @public */
export async function reinitCreateNewGroup(params: {
  context: MlsContext
  state: ClientState
  keyPackage: KeyPackage
  privateKeyPackage: PrivateKeyPackage
  memberKeyPackages: KeyPackage[]
  groupId: Uint8Array
  cipherSuite: CiphersuiteName | number
  extensions?: GroupContextExtension[]
  provider?: CryptoProvider
  ratchetTreeExtension?: boolean
  wireAsPublicMessage?: boolean
  leafNodePatch?: LeafNodePatch
}): Promise<CreateCommitResult> {
  const {
    context,
    state,
    keyPackage,
    privateKeyPackage,
    memberKeyPackages,
    groupId,
    cipherSuite,
    extensions,
    provider,
    ratchetTreeExtension,
    wireAsPublicMessage,
    leafNodePatch,
  } = params
  const authService = context.authService
  const cs = await (provider ?? defaultCryptoProvider).getCiphersuiteImpl(resolveCiphersuiteId(cipherSuite))
  const newGroup = await createGroup({
    context: { ...context, cipherSuite: cs },
    groupId,
    keyPackage,
    privateKeyPackage,
    extensions,
  })

  const addProposals: Proposal[] = memberKeyPackages.map((kp) => ({
    proposalType: defaultProposalTypes.add,
    add: { keyPackage: kp },
  }))

  const psk = makeResumptionPsk(state, resumptionPSKUsages.reinit, cs)

  const resumptionPsk: Proposal = {
    proposalType: defaultProposalTypes.psk,
    psk: {
      preSharedKeyId: psk.id,
    },
  }

  return createCommitInternal({
    context: { ...context, cipherSuite: cs, authService },
    state: newGroup,
    resumingFromState: state,
    extraProposals: [...addProposals, resumptionPsk],
    ratchetTreeExtension,
    wireAsPublicMessage,
    leafNodePatch,
  })
}

function makeResumptionPsk(
  state: ClientState,
  usage: ResumptionPSKUsageValue,
  cs: CiphersuiteImpl,
): { id: PskId; secret: Uint8Array } {
  const secret = state.keySchedule.resumptionPsk

  const pskNonce = cs.rng.randomBytes(cs.kdf.size)

  const psk = {
    pskEpoch: state.groupContext.epoch,
    pskGroupId: state.groupContext.groupId,
    psktype: pskTypes.resumption,
    pskNonce,
    usage,
  } as const

  return { id: psk, secret }
}

/** @public */
export async function branchGroup(params: {
  context: MlsContext
  state: ClientState
  keyPackage: KeyPackage
  privateKeyPackage: PrivateKeyPackage
  memberKeyPackages: KeyPackage[]
  newGroupId: Uint8Array
  extensions?: GroupContextExtension[]
  ratchetTreeExtension?: boolean
  wireAsPublicMessage?: boolean
  leafNodePatch?: LeafNodePatch
}): Promise<CreateCommitResult> {
  const {
    context,
    state,
    keyPackage,
    privateKeyPackage,
    memberKeyPackages,
    newGroupId,
    extensions,
    ratchetTreeExtension,
    wireAsPublicMessage,
    leafNodePatch,
  } = params
  const cs = context.cipherSuite
  const authService = context.authService
  const resumptionPsk = makeResumptionPsk(state, resumptionPSKUsages.branch, cs)

  const newGroup = await createGroup({
    context: { ...context, cipherSuite: cs, authService },
    groupId: newGroupId,
    keyPackage,
    privateKeyPackage,
    extensions: extensions ?? state.groupContext.extensions,
  })

  const addMemberProposals: ProposalAdd[] = memberKeyPackages.map((kp) => ({
    proposalType: defaultProposalTypes.add,
    add: {
      keyPackage: kp,
    },
  }))

  const branchPskProposal: ProposalPSK = {
    proposalType: defaultProposalTypes.psk,
    psk: {
      preSharedKeyId: resumptionPsk.id,
    },
  }

  return createCommitInternal({
    context: { ...context, cipherSuite: cs, authService },
    state: newGroup,
    resumingFromState: state,
    extraProposals: [...addMemberProposals, branchPskProposal],
    ratchetTreeExtension,
    wireAsPublicMessage,
    leafNodePatch,
  })
}

/** @public */
export async function joinGroupFromBranch(params: {
  context: MlsContext
  oldState: ClientState
  welcome: Welcome
  keyPackage: KeyPackage
  privateKeyPackage: PrivateKeyPackage
  ratchetTree?: RatchetTree
}): Promise<ClientState> {
  const context = params.context
  const oldState = params.oldState

  const result = await joinGroupInternal({
    context,
    welcome: params.welcome,
    keyPackage: params.keyPackage,
    privateKeys: params.privateKeyPackage,
    ratchetTree: params.ratchetTree,
    resumingFromState: oldState,
    expectedResumptionPskUsage: resumptionPSKUsages.branch,
  })

  if (result.state.groupContext.version !== oldState.groupContext.version) throw new ValidationError("Version mismatch")
  if (result.state.groupContext.cipherSuite !== oldState.groupContext.cipherSuite)
    throw new ValidationError("Ciphersuite mismatch")

  const oldLeaves = oldState.ratchetTree.filter((node) => node?.nodeType === nodeTypes.leaf)
  const newLeaves = result.state.ratchetTree.filter((node) => node?.nodeType === nodeTypes.leaf)
  const knownMatches: CredentialBatchItem[] = []
  const unmatchedCredentials: CredentialWithKey[] = []
  for (const node of newLeaves) {
    const credential = { credential: node.leaf.credential, signaturePublicKey: node.leaf.signaturePublicKey }
    const old = oldLeaves.find((old) => credentialEquals(node.leaf.credential, old.leaf.credential))
    if (old === undefined) unmatchedCredentials.push(credential)
    else {
      knownMatches.push({
        ...credential,
        oldCredential: { credential: old.leaf.credential, signaturePublicKey: old.leaf.signaturePublicKey },
      })
    }
  }

  const authService = context.authService
  if (knownMatches.length > 0) {
    const authenticated = await authService.validateCredentialBatch(chunk(knownMatches, authService.batchSize))
    if (authenticated.kind === "error") unmatchedCredentials.push(...knownMatches)
  }

  // Find an original member whose identity the AS accepts as a predecessor for each remaining credential.
  for (const credential of unmatchedCredentials) {
    let matched = false
    for (const old of oldLeaves) {
      const authenticated = await authService.validateCredentialBatch([
        [
          {
            ...credential,
            oldCredential: { credential: old.leaf.credential, signaturePublicKey: old.leaf.signaturePublicKey },
          },
        ],
      ])
      if (authenticated.kind === "ok") {
        matched = true
        break
      }
    }
    if (!matched) throw new ValidationError("Branch contains a member not present in the original group")
  }

  return result.state
}

/** @public */
export async function joinGroupFromReinit(params: {
  context: MlsContext
  suspendedState: ClientState
  welcome: Welcome
  keyPackage: KeyPackage
  privateKeyPackage: PrivateKeyPackage
  ratchetTree?: RatchetTree
  provider?: CryptoProvider
}): Promise<ClientState> {
  const context = params.context
  const suspendedState = params.suspendedState
  if (suspendedState.groupActiveState.kind !== "suspendedPendingReinit")
    throw new UsageError("Cannot reinit because no init proposal found in last commit")

  const provider = params.provider ?? defaultCryptoProvider
  const cs = await provider.getCiphersuiteImpl(suspendedState.groupActiveState.reinit.cipherSuite)

  const result = await joinGroupInternal({
    context: { ...context, cipherSuite: cs },
    welcome: params.welcome,
    keyPackage: params.keyPackage,
    privateKeys: params.privateKeyPackage,
    ratchetTree: params.ratchetTree,
    resumingFromState: suspendedState,
    expectedResumptionPskUsage: resumptionPSKUsages.reinit,
  })

  return result.state
}
