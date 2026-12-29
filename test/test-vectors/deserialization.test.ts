import type { ExpectStatic } from "vitest"
import json from "../../test_vectors/deserialization.json"
import { hexToBytes } from "@noble/ciphers/utils.js"
import { determineLength } from "../../src/codec/variableLength.js"

test.concurrent.for(json.map((x, index) => [index, x] as const))(
  "deserialization test vectors %i",
  ([_index, x], { expect }) => {
    checkLength(x.vlbytes_header, x.length, expect)
  },
)

function checkLength(header: string, len: number, expect: ExpectStatic) {
  const { length } = determineLength(hexToBytes(header))
  expect(length).toBe(len)
}
