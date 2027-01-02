import { sha256 } from "@noble/hashes/sha2.js"
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js"
import { makePqKem } from "../../src/crypto/implementation/default/makePqKem.js"
import vectors from "../fixtures/pq/hpke.json"

// First base-mode vector per KEM from draft-ietf-hpke-pq, with pkRm reduced to its SHA-256 digest.
// https://github.com/hpkewg/hpke-pq/blob/6433c8fce0b8b749dfc86c1095081a88698ccfab/test-vectors.json
const kems = {
  0x0041: "MLKEM768",
  0x0042: "MLKEM1024",
  0x0050: "MLKEM768-P256",
  0x0051: "MLKEM1024-P384",
  0x647a: "MLKEM768-X25519",
} as const

describe("draft-ietf-hpke-pq known answers", () => {
  for (const [id, name] of Object.entries(kems)) {
    test(name, async () => {
      const kem = await makePqKem(name)
      expect(kem.id).toBe(Number(id))
      const vector = vectors.find((v) => v.kemId === kem.id)!
      const { privateKey, publicKey } = await kem.deriveKeyPair(hexToBytes(vector.ikm))
      expect(bytesToHex(new Uint8Array(await kem.serializePrivateKey(privateKey)))).toBe(vector.privateKey)
      expect(bytesToHex(sha256(new Uint8Array(await kem.serializePublicKey(publicKey))))).toBe(vector.publicKeySha256)

      const secret = await kem.decap({ recipientKey: privateKey, enc: hexToBytes(vector.enc) })
      expect(bytesToHex(new Uint8Array(secret))).toBe(vector.sharedSecret)
    })
  }
})
