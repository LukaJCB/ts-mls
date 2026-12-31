import { AuthenticationService } from "./authenticationService.js"
import type { ClientState } from "./clientState.js"
import { decode } from "./codec/tlsDecoder.js"
import { encode } from "./codec/tlsEncoder.js"
import { Hpke, PublicKey } from "./crypto/hpke.js"
import { defaultExtensionTypes } from "./defaultExtensionType.js"
import { defaultProposalTypes } from "./defaultProposalType.js"
import { findExtension } from "./extension.js"
import { KeyPackage, keyPackageDecoder, keyPackageEncoder } from "./keyPackage.js"
import { defaultLifetimeConfig } from "./lifetimeConfig.js"
import { CodecError, UsageError, ValidationError } from "./mlsError.js"
import { MlsContext } from "./mlsContext.js"
import { ProposalAdd } from "./proposal.js"
import { fastEqual } from "./util/byteArray.js"
import { throwIfDefined } from "./validation.js"
import { importKeyPackageInitKey, validateKeyPackage } from "./validationStructural.js"

/** @public */
export interface PrepareAddParams {
  context: MlsContext
  state: ClientState
  keyPackage: KeyPackage
}

/**
 * A locally authenticated Add with its imported Welcome key. Use the returned object directly in
 * `createCommit` with the same group, HPKE provider, and authentication service.
 * @public
 */
export interface PreparedAdd {
  readonly proposal: ProposalAdd
  readonly importedInitKey: PublicKey
}

const preparedAdds = new WeakMap<
  PreparedAdd,
  {
    keyPackageBytes: Uint8Array
    groupId: Uint8Array
    hpke: Hpke
    authService: AuthenticationService
    initKey: PublicKey
  }
>()

/**
 * Imports the init key and authenticates the credential for a local Commit. The Commit reuses both results
 * and still checks the KeyPackage against the current group state.
 * @public
 */
export async function prepareAdd({ context, state, keyPackage }: PrepareAddParams): Promise<PreparedAdd> {
  const { authService, cipherSuite } = context
  const groupId = state.groupContext.groupId.slice()
  const keyPackageBytes = encode(keyPackageEncoder, keyPackage)
  const snapshot = decodeKeyPackage(keyPackageBytes.slice())
  const importedInitKey = await validateAndAuthenticateKeyPackage({ context, state, keyPackage: snapshot })
  const prepared = { proposal: addProposal(snapshot), importedInitKey }
  preparedAdds.set(prepared, {
    keyPackageBytes,
    groupId,
    hpke: cipherSuite.hpke,
    authService,
    initKey: importedInitKey,
  })
  return prepared
}

export function resolvePreparedAdd(prepared: PreparedAdd, context: MlsContext, state: ClientState): PreparedAdd {
  // eslint-disable-next-line no-object-comparison/collection-reference-lookup -- Only the original prepared object can reuse authentication.
  const metadata = preparedAdds.get(prepared)
  if (
    metadata === undefined ||
    !Object.is(metadata.hpke, context.cipherSuite.hpke) ||
    !Object.is(metadata.authService, context.authService) ||
    !fastEqual(metadata.groupId, state.groupContext.groupId)
  ) {
    throw new UsageError(
      "PreparedAdd must come from prepareAdd for this group, HPKE provider, and authentication service",
    )
  }

  const keyPackageBytes = encode(keyPackageEncoder, prepared.proposal.add.keyPackage)
  if (
    prepared.proposal.proposalType !== defaultProposalTypes.add ||
    !Object.is(prepared.importedInitKey, metadata.initKey) ||
    !fastEqual(metadata.keyPackageBytes, keyPackageBytes)
  ) {
    throw new UsageError("PreparedAdd was modified after preparation")
  }

  const keyPackage = decodeKeyPackage(keyPackageBytes)
  if (keyPackage.cipherSuite !== state.groupContext.cipherSuite) throw new ValidationError("Invalid CipherSuite")
  return { proposal: addProposal(keyPackage), importedInitKey: metadata.initKey }
}

function decodeKeyPackage(bytes: Uint8Array): KeyPackage {
  const keyPackage = decode(keyPackageDecoder, bytes)
  if (keyPackage === undefined) throw new CodecError("Could not decode KeyPackage for prepareAdd")
  return keyPackage
}

function addProposal(keyPackage: KeyPackage): ProposalAdd {
  return { proposalType: defaultProposalTypes.add, add: { keyPackage } }
}

/** @public */
export async function processKeyPackage(params: {
  context: MlsContext
  state: ClientState
  keyPackage: KeyPackage
}): Promise<ProposalAdd> {
  await validateAndAuthenticateKeyPackage(params)
  return addProposal(params.keyPackage)
}

async function validateAndAuthenticateKeyPackage({ context, state, keyPackage }: PrepareAddParams): Promise<PublicKey> {
  const { authService, cipherSuite, clientConfig } = context
  const requiredCapabilities = findExtension(defaultExtensionTypes.required_capabilities, state.groupContext.extensions)
  const initKey = await importKeyPackageInitKey(keyPackage, state.groupContext.cipherSuite, cipherSuite.hpke)
  throwIfDefined(
    await validateKeyPackage(
      keyPackage,
      state.groupContext,
      requiredCapabilities,
      false,
      clientConfig?.lifetimeConfig ?? defaultLifetimeConfig,
      cipherSuite,
    ),
  )

  const { credential, signaturePublicKey } = keyPackage.leafNode
  const result = await authService.validateCredentialBatch([[{ credential, signaturePublicKey }]])
  if (result.kind === "error") throw new ValidationError(`Could not validate credential: ${result.error}`)
  return initKey
}
