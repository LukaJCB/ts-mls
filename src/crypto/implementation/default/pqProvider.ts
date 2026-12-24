import { AeadAlgorithm } from "../../aead.js"
import { CryptoProvider } from "../../provider.js"
import { SignatureAlgorithm } from "../../signature.js"
import { runCryptoOperation, wrapCiphersuiteErrors } from "../../errors.js"
import { makeHashImpl } from "./makeHashImpl.js"
import { makeHpke } from "./makeHpke.js"
import { makeKdf, makeKdfImpl } from "./makeKdfImpl.js"
import { makeNobleSignatureImpl } from "./makeNobleSignatureImpl.js"
import { makePqKem, PqKemName } from "./makePqKem.js"
import { defaultCryptoProvider } from "./provider.js"
import { defaultRng } from "./rng.js"

/**
 * Experimental IDs from draft-ietf-mls-pq-ciphersuites-08.
 * These suites are excluded from defaultCapabilities().
 * @public
 */
export const pqCiphersuites = {
  MLS_128_MLKEM768X25519_AES128GCM_SHA256_Ed25519: 0x0010,
  MLS_128_MLKEM768X25519_AES256GCM_SHA384_Ed25519: 0x0011,
  MLS_128_MLKEM768P256_AES128GCM_SHA256_P256: 0x0012,
  MLS_128_MLKEM768P256_AES256GCM_SHA384_P256: 0x0013,
  MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384: 0x0014,
  MLS_128_MLKEM768_AES256GCM_SHA384_Ed25519: 0x0015,
  MLS_128_MLKEM768_AES256GCM_SHA384_P256: 0x0016,
  MLS_192_MLKEM1024_AES256GCM_SHA384_P384: 0x0017,
  MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44: 0x0020,
  MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65: 0x0021,
  MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87: 0x0022,
} as const

type PqId = (typeof pqCiphersuites)[keyof typeof pqCiphersuites]

function suite(kem: PqKemName, aead: AeadAlgorithm, signature: SignatureAlgorithm) {
  // Draft 08, table 2 pairs AES-128 with SHA-256 and all other AEADs with SHA-384.
  const hash = aead === "AES128GCM" ? "SHA-256" : "SHA-384"
  const kdf = aead === "AES128GCM" ? "HKDF-SHA256" : "HKDF-SHA384"
  return { kem, aead, signature, hash, kdf } as const
}

const suites: Record<number, ReturnType<typeof suite>> = {
  0x0010: suite("MLKEM768-X25519", "AES128GCM", "Ed25519"),
  0x0011: suite("MLKEM768-X25519", "AES256GCM", "Ed25519"),
  0x0012: suite("MLKEM768-P256", "AES128GCM", "P256"),
  0x0013: suite("MLKEM768-P256", "AES256GCM", "P256"),
  0x0014: suite("MLKEM1024-P384", "AES256GCM", "P384"),
  0x0015: suite("MLKEM768", "AES256GCM", "Ed25519"),
  0x0016: suite("MLKEM768", "AES256GCM", "P256"),
  0x0017: suite("MLKEM1024", "AES256GCM", "P384"),
  0x0020: suite("MLKEM768-X25519", "CHACHA20POLY1305", "ML-DSA-44"),
  0x0021: suite("MLKEM768", "AES256GCM", "ML-DSA-65"),
  0x0022: suite("MLKEM1024", "AES256GCM", "ML-DSA-87"),
} satisfies Record<PqId, ReturnType<typeof suite>>

/**
 * Supports draft-ietf-mls-pq-ciphersuites-08 in addition to the default suites.
 * @public
 */
export const pqCryptoProvider: CryptoProvider = {
  getCiphersuiteImpl(id) {
    const cs = suites[id]
    if (cs === undefined) return defaultCryptoProvider.getCiphersuiteImpl(id)
    return runCryptoOperation("Ciphersuite initialization", async () => {
      const kem = await makePqKem(cs.kem)
      return wrapCiphersuiteErrors({
        id,
        kdf: makeKdfImpl(makeKdf(cs.kdf)),
        hash: makeHashImpl(crypto.subtle, cs.hash),
        signature: await makeNobleSignatureImpl(cs.signature),
        hpke: await makeHpke({ kem, kdf: cs.kdf, aead: cs.aead }),
        rng: defaultRng,
      })
    })
  },
}
