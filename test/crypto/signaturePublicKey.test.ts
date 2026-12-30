import { getCiphersuiteImpl } from "../../src/index.js"

describe.each([
  ["MLS_128_DHKEMP256_AES128GCM_SHA256_P256", 65],
  ["MLS_256_DHKEMP384_AES256GCM_SHA384_P384", 97],
  ["MLS_256_DHKEMP521_AES256GCM_SHA512_P521", 133],
] as const)("%s signature public keys", (cipherSuite, expectedLength) => {
  test("are encoded as uncompressed points", async () => {
    const impl = await getCiphersuiteImpl(cipherSuite)
    const { signKey, publicKey } = await impl.signature.keygen()

    expect(publicKey).toHaveLength(expectedLength)
    expect(publicKey[0]).toBe(0x04)

    const message = new TextEncoder().encode("test message")
    const signature = await impl.signature.sign(signKey, message)
    await expect(impl.signature.verify(publicKey, message, signature)).resolves.toBe(true)
  })
})
