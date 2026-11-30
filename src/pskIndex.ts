import { CiphersuiteImpl } from "./crypto/ciphersuite.js"
import { ValidationError } from "./mlsError.js"
import { PskId, pskTypes, resumptionPSKUsages, updatePskSecret } from "./presharedkey.js"

export interface PskIndex {
  findPsk(preSharedKeyId: PskId): Uint8Array | undefined
}

export function validatePskId(id: PskId, nonceLength: number, isResumption = false): void {
  if (id.pskNonce.length !== nonceLength) throw new ValidationError("PSK nonce must have length KDF.Nh")
  if (id.psktype === pskTypes.resumption && !isResumption) {
    if (id.usage === resumptionPSKUsages.branch)
      throw new ValidationError("Resumption PSK usage branch is only allowed when branching")
    if (id.usage === resumptionPSKUsages.reinit)
      throw new ValidationError("Resumption PSK usage reinit is only allowed when reinitializing")
  }
}

export async function accumulatePskSecret(
  groupedPsk: PskId[],
  pskSearch: PskIndex,
  cs: CiphersuiteImpl,
  zeroes: Uint8Array,
  isResumption = false,
): Promise<Uint8Array> {
  let secret = zeroes
  const count = groupedPsk.length
  for (const [index, id] of groupedPsk.entries()) {
    validatePskId(id, cs.kdf.size, isResumption)
    const psk = pskSearch.findPsk(id)
    if (psk === undefined) throw new ValidationError("Could not find pskId referenced in proposal")
    secret = await updatePskSecret(secret, id, psk, index, count, cs)
  }
  return secret
}
