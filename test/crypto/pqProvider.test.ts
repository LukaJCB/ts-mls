import {
  defaultCapabilities,
  defaultCryptoProvider,
  DependencyError,
  pqCiphersuites,
  pqCryptoProvider,
} from "../../src/index.js"

describe("draft PQ provider", () => {
  test("draft suites are neither advertised nor enabled by default", async () => {
    const advertised = defaultCapabilities().ciphersuites
    for (const id of Object.values(pqCiphersuites)) {
      expect(advertised).not.toContain(id)
      await expect(defaultCryptoProvider.getCiphersuiteImpl(id)).rejects.toThrow(DependencyError)
    }
  })

  test("retains classical and private-use suites and rejects unknown IDs", async () => {
    for (const id of [0x0001, 0xf016]) {
      const suite = await pqCryptoProvider.getCiphersuiteImpl(id)
      expect(suite.id).toBe(id)
      expect(suite.kdf.size).toBe(32)
    }
    await expect(pqCryptoProvider.getCiphersuiteImpl(0xffff)).rejects.toThrow(DependencyError)
  })

  test("uses the draft key and digest sizes for each wire ID", async () => {
    for (const id of [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x20, 0x21, 0x22]) {
      const suite = await pqCryptoProvider.getCiphersuiteImpl(id)
      const aes128 = id === 0x10 || id === 0x12
      expect(suite.id).toBe(id)
      expect(suite.hpke.keyLength).toBe(aes128 ? 16 : 32)
      expect(suite.kdf.size).toBe(aes128 ? 32 : 48)
      expect(await suite.hash.digest(new Uint8Array())).toHaveLength(suite.kdf.size)
    }
  })
})
