import { CiphersuiteImpl } from "./crypto/ciphersuite.js"
import { ValidationError } from "./mlsError.js"
import { PskId, updatePskSecret } from "./presharedkey.js"

export interface PskIndex {
  findPsk(preSharedKeyId: PskId): Uint8Array | undefined
}

export async function accumulatePskSecret(
  groupedPsk: PskId[],
  pskSearch: PskIndex,
  cs: CiphersuiteImpl,
  zeroes: Uint8Array,
): Promise<Uint8Array> {
  let secret = zeroes
  const count = groupedPsk.length
  for (const [index, id] of groupedPsk.entries()) {
    const psk = pskSearch.findPsk(id)
    if (psk === undefined) throw new ValidationError("Could not find pskId referenced in proposal")
    secret = await updatePskSecret(secret, id, psk, index, count, cs)
  }
  return secret
}
