import type { ExpectStatic } from "vitest"
import { CiphersuiteImpl } from "../../src/crypto/ciphersuite.js"
import { hexToBytes } from "@noble/ciphers/utils.js"
import json from "../../test_vectors/transcript-hashes.json"
import { authenticatedContentDecoder } from "../../src/authenticatedContent.js"
import { createConfirmedHash, createInterimHash } from "../../src/transcriptHash.js"
import { contentTypes } from "../../src/contentType.js"
import { defaultCryptoProvider } from "../../src/index.js"

test.concurrent.for(json.map((x, index) => [index, x] as const))(
  `transcript-hashes test vectors %i`,
  async ([_index, x], { expect }) => {
    const impl = await defaultCryptoProvider.getCiphersuiteImpl(x.cipher_suite)
    await testTranscriptHash(
      x.authenticated_content,
      x.confirmation_key,
      x.confirmed_transcript_hash_after,
      x.interim_transcript_hash_after,
      x.interim_transcript_hash_before,
      impl,
      expect,
    )
  },
)

async function testTranscriptHash(
  authenticatedContent: string,
  confirmationKey: string,
  confirmedHashAfter: string,
  interimHashAfter: string,
  interimHashBefore: string,
  impl: CiphersuiteImpl,
  expect: ExpectStatic,
) {
  const auth = authenticatedContentDecoder(hexToBytes(authenticatedContent), 0)
  if (
    auth === undefined ||
    auth[0].content.contentType !== contentTypes.commit ||
    auth[0].auth.contentType !== contentTypes.commit
  ) {
    throw new Error("Could not decode authenticated content")
  }

  const confirmationTag = auth[0].auth.confirmationTag

  const verified = await impl.hash.verifyMac(
    hexToBytes(confirmationKey),
    confirmationTag,
    hexToBytes(confirmedHashAfter),
  )
  expect(verified).toBe(true)

  const input = { wireformat: auth[0].wireformat, content: auth[0].content, signature: auth[0].auth.signature }

  const computedConfirmedHash = await createConfirmedHash(hexToBytes(interimHashBefore), input, impl.hash)

  expect(computedConfirmedHash).toStrictEqual(hexToBytes(confirmedHashAfter))

  const computedInterimHash = await createInterimHash(hexToBytes(confirmedHashAfter), confirmationTag, impl.hash)
  expect(computedInterimHash).toStrictEqual(hexToBytes(interimHashAfter))
}
