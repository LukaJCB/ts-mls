import {
  LeafNodeExtension,
  GroupContextExtension,
  extensionEncoder,
  leafNodeExtensionDecoder,
  groupContextExtensionDecoder,
  groupInfoExtensionDecoder,
  customExtensionDecoder,
  makeCustomExtension,
} from "../../src/extension.js"
import { defaultExtensionTypes } from "../../src/defaultExtensionType.js"
import { createRoundtripTest } from "./roundtrip.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { greaseValues } from "../../src/greaseValues.js"
import { encode } from "../../src/codec/tlsEncoder.js"

describe("Extension roundtrip", () => {
  test.each(greaseValues)("rejects GREASE extension %i only in GroupContext", (extensionType) => {
    const extension = makeCustomExtension({ extensionType, extensionData: new Uint8Array([1, 2, 3]) })
    const bytes = encode(extensionEncoder, extension)
    expect(groupContextExtensionDecoder(bytes, 0)).toBeUndefined()
    expect(leafNodeExtensionDecoder(bytes, 0)?.[0]).toStrictEqual(extension)
    expect(groupInfoExtensionDecoder(bytes, 0)?.[0]).toStrictEqual(extension)
    expect(customExtensionDecoder(bytes, 0)?.[0]).toStrictEqual(extension)
  })

  test.each([0xf000, 0xfafa])("preserves unknown GroupContext extension %i", (extensionType) => {
    const extension = makeCustomExtension({ extensionType, extensionData: new Uint8Array([1, 2, 3]) })
    createRoundtripTest(extensionEncoder, groupContextExtensionDecoder)(extension)
  })

  test("roundtrips minimal", () => {
    const roundtrip = createRoundtripTest(extensionEncoder, leafNodeExtensionDecoder)
    const e: LeafNodeExtension = {
      extensionType: defaultExtensionTypes.application_id,
      extensionData: new Uint8Array([]),
    }
    roundtrip(e)
  })

  test("roundtrips external_senders", () => {
    const roundtrip = createRoundtripTest(extensionEncoder, groupContextExtensionDecoder)
    const e: GroupContextExtension = {
      extensionType: defaultExtensionTypes.external_senders,
      extensionData: [
        {
          signaturePublicKey: new Uint8Array([]),
          credential: {
            credentialType: defaultCredentialTypes.basic,
            identity: new Uint8Array(),
          },
        },
      ],
    }
    roundtrip(e)
  })

  test("roundtrips required_capabilities", () => {
    const roundtrip = createRoundtripTest(extensionEncoder, groupContextExtensionDecoder)
    const e: GroupContextExtension = {
      extensionType: defaultExtensionTypes.required_capabilities,
      extensionData: {
        extensionTypes: [6, 7, 8],
        proposalTypes: [9, 10],
        credentialTypes: [defaultCredentialTypes.basic],
      },
    }
    roundtrip(e)
  })
})
