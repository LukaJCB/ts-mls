import { CiphersuiteImpl, CiphersuiteName, ciphersuites } from "./ciphersuite.js"
import { CryptoProvider } from "./provider.js"
import { defaultCryptoProvider } from "./implementation/default/provider.js"
import { UsageError } from "../mlsError.js"

export function resolveCiphersuiteId(cs: CiphersuiteName | number): number {
  const id = typeof cs === "number" ? cs : ciphersuites[cs]
  if (!Number.isInteger(id) || id < 1 || id > 0xffff) throw new UsageError("Invalid ciphersuite ID")
  return id
}

/** @public */
export async function getCiphersuiteImpl(
  cs: CiphersuiteName | number,
  provider: CryptoProvider = defaultCryptoProvider,
): Promise<CiphersuiteImpl> {
  return provider.getCiphersuiteImpl(resolveCiphersuiteId(cs))
}
