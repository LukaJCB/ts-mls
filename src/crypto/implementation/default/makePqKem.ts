import type { KemInterface } from "@hpke/core"
import { DependencyError } from "../../../mlsError.js"

const ids = {
  "MLKEM768-X25519": 0x647a,
  "MLKEM768-P256": 0x0050,
  "MLKEM1024-P384": 0x0051,
  MLKEM768: 0x0041,
  MLKEM1024: 0x0042,
}
export type PqKemName = keyof typeof ids

async function loadKem(name: PqKemName) {
  try {
    const { shake256 } = await import("@noble/hashes/sha3.js")
    if (name === "MLKEM768" || name === "MLKEM1024") {
      const { ml_kem768, ml_kem1024 } = await import("@noble/post-quantum/ml-kem.js")
      return { shake256, kem: name === "MLKEM768" ? ml_kem768 : ml_kem1024 }
    }
    const hybrid = await import("@noble/post-quantum/hybrid.js")
    const kems = {
      "MLKEM768-X25519": hybrid.ml_kem768_x25519,
      "MLKEM768-P256": hybrid.ml_kem768_p256,
      "MLKEM1024-P384": hybrid.ml_kem1024_p384,
    }
    return { shake256, kem: kems[name] }
  } catch (cause) {
    throw new DependencyError("Install @noble/post-quantum and @noble/hashes to use " + name, { cause })
  }
}

function bytes(input: ArrayBufferLike | ArrayBufferView): Uint8Array {
  return ArrayBuffer.isView(input)
    ? new Uint8Array(input.buffer, input.byteOffset, input.byteLength)
    : new Uint8Array(input)
}

class PqKey implements CryptoKey {
  readonly extractable = true
  readonly usages: KeyUsage[] = []
  constructor(
    readonly algorithm: KeyAlgorithm,
    readonly type: "public" | "private",
    readonly data: Uint8Array,
  ) {}
}

// draft-ietf-hpke-pq stores the seed, even when Noble uses an expanded ML-KEM secret key.
export async function makePqKem(name: PqKemName): Promise<KemInterface> {
  const { kem, shake256 } = await loadKem(name)
  const id = ids[name]
  const { seed: privateKeySize, publicKey: publicKeySize, cipherText: encSize } = kem.lengths
  if (privateKeySize === undefined || publicKeySize === undefined || encSize === undefined)
    throw new Error("Missing KEM lengths for " + name)

  function makeKey(type: "private" | "public", data: Uint8Array) {
    if (data.length !== (type === "public" ? publicKeySize : privateKeySize))
      throw new Error("Invalid key length for " + name)
    return new PqKey({ name }, type, data)
  }

  function read(key: CryptoKey, type: "private" | "public") {
    if (!(key instanceof PqKey) || key.algorithm.name !== name || key.type !== type)
      throw new Error("Invalid key for " + name)
    return key.data
  }

  function keyPair(seed: Uint8Array) {
    const { publicKey } = kem.keygen(seed)
    return { privateKey: makeKey("private", seed), publicKey: makeKey("public", publicKey) }
  }

  return {
    id: id as KemInterface["id"],
    secretSize: 32,
    publicKeySize,
    privateKeySize,
    encSize,
    async serializePublicKey(key) {
      return read(key, "public").slice().buffer
    },
    async serializePrivateKey(key) {
      return read(key, "private").slice().buffer
    },
    async deserializePublicKey(key) {
      return makeKey("public", bytes(key).slice())
    },
    async deserializePrivateKey(key) {
      return makeKey("private", bytes(key).slice())
    },
    async importKey(format, key, isPublic = true) {
      if (format !== "raw" || !(key instanceof ArrayBuffer)) throw new Error("Expected raw key for " + name)
      return makeKey(isPublic ? "public" : "private", new Uint8Array(key.slice(0)))
    },
    async generateKeyPair() {
      return keyPair(crypto.getRandomValues(new Uint8Array(privateKeySize)))
    },
    async deriveKeyPair(ikm) {
      // SHAKE256.LabeledDerive(ikm, "DeriveKeyPair", "", Nsk), with two-byte lengths.
      const encoder = new TextEncoder()
      const label = encoder.encode("DeriveKeyPair")
      const seed = shake256
        .create({ dkLen: privateKeySize })
        .update(bytes(ikm))
        .update(encoder.encode("HPKE-v1KEM"))
        .update(new Uint8Array([id >> 8, id & 255, 0, label.length]))
        .update(label)
        .update(new Uint8Array([0, privateKeySize]))
        .digest()
      return keyPair(seed)
    },
    async encap({ recipientPublicKey, ekm }) {
      if (ekm && "privateKey" in ekm) throw new Error("Expected raw encapsulation randomness")
      const { cipherText, sharedSecret } = kem.encapsulate(read(recipientPublicKey, "public"), ekm && bytes(ekm))
      return { enc: cipherText.buffer, sharedSecret: sharedSecret.buffer }
    },
    async decap({ recipientKey, enc }) {
      const seed = read("privateKey" in recipientKey ? recipientKey.privateKey : recipientKey, "private")
      const secretKey = name === "MLKEM768" || name === "MLKEM1024" ? kem.keygen(seed).secretKey : seed
      return kem.decapsulate(bytes(enc), secretKey).buffer
    },
  }
}
