import { defaultCapabilities } from "../src/defaultCapabilities.js"
import {
  groupContextExtensionsSupportedByCapabilities,
  leafNodeExtensionsListedInCapabilities,
  LeafNodeExtension,
  makeCustomExtension,
} from "../src/extension.js"
import { greaseValues } from "../src/greaseValues.js"
import { capabiltiesAreSupported, validateLeafNodeKeyPackage } from "../src/validationStructural.js"
import { getCiphersuiteImpl } from "../src/crypto/getCiphersuiteImpl.js"
import { defaultCredentialTypes } from "../src/defaultCredentialType.js"
import { generateKeyPackage } from "../src/keyPackage.js"
import { defaultLifetimeConfig } from "../src/lifetimeConfig.js"
import { greaseCapabilities, greaseExtensions } from "../src/grease.js"
import { verifyLeafNodeSignature } from "../src/leafNode.js"
import { defaultExtensionTypes } from "../src/defaultExtensionType.js"
import { createGroup } from "../src/clientState.js"
import { createUpdateProposal } from "../src/createMessage.js"
import { createCommit } from "../src/createCommit.js"
import { unsafeTestingAuthenticationService } from "../src/authenticationService.js"
import { wireformats } from "../src/wireformat.js"

afterEach(() => vi.restoreAllMocks())

test("default capabilities reflect non-default LeafNode extensions without relying on random GREASE", () => {
  vi.spyOn(Math, "random").mockReturnValue(0.99)
  const leafNodeExtensions: LeafNodeExtension[] = [
    { extensionType: defaultExtensionTypes.application_id, extensionData: new Uint8Array() },
    makeCustomExtension({ extensionType: greaseValues[0], extensionData: new Uint8Array() }),
    makeCustomExtension({ extensionType: 0xfafa, extensionData: new Uint8Array() }),
  ]
  expect(defaultCapabilities(leafNodeExtensions).extensions).toStrictEqual([greaseValues[0], 0xfafa])
})

test.each([0, 1])("GREASE generation uses only reserved IDs (probability: %s)", (probabilityPerGreaseValue) => {
  const config = { probabilityPerGreaseValue }
  const expected = probabilityPerGreaseValue === 0 ? [] : [...greaseValues]
  expect(greaseExtensions(config).map((extension) => extension.extensionType)).toStrictEqual(expected)
  const capabilities = { ...defaultCapabilities(), extensions: [0xfafa, ...expected] }
  const greased = greaseCapabilities(config, capabilities)
  expect(greased.extensions).toStrictEqual([0xfafa, ...expected])
  expect(capabilities.extensions).toStrictEqual([0xfafa, ...expected])
})

test.each(greaseValues)("advertising GREASE extension %i does not indicate actual support", (type) => {
  const capabilities = { ...defaultCapabilities(), extensions: [type] }
  const extension = makeCustomExtension({ extensionType: type, extensionData: new Uint8Array() })
  expect(leafNodeExtensionsListedInCapabilities([extension], capabilities)).toBe(true)
  expect(leafNodeExtensionsListedInCapabilities([extension], { extensions: [] })).toBe(false)
  expect(
    capabiltiesAreSupported({ extensionTypes: [type], proposalTypes: [], credentialTypes: [] }, capabilities),
  ).toBe(false)
  expect(capabilities.extensions).toStrictEqual([type])
})

test.each([0xf000, 0xfafa])("custom extension %i still counts as supported when advertised", (type) => {
  const capabilities = { ...defaultCapabilities(), extensions: [...greaseValues, type] }
  const extension = makeCustomExtension({ extensionType: type, extensionData: new Uint8Array() })
  expect(groupContextExtensionsSupportedByCapabilities([extension], capabilities)).toBe(true)
  expect(
    capabiltiesAreSupported({ extensionTypes: [type], proposalTypes: [], credentialTypes: [] }, capabilities),
  ).toBe(true)
  expect(groupContextExtensionsSupportedByCapabilities([extension], { extensions: [...greaseValues] })).toBe(false)
})

test.each([true, false])(
  "LeafNode generation advertises its GREASE extensions (already advertised: %s)",
  async (advertised) => {
    const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
    const capabilities = { ...defaultCapabilities(), extensions: advertised ? [...greaseValues] : [] }
    const extensionsBefore = capabilities.extensions.slice()
    const generated = await generateKeyPackage({
      cipherSuite: impl,
      credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("alice") },
      capabilities,
      leafNodeExtensions: greaseExtensions({ probabilityPerGreaseValue: 1 }),
    })
    const error = await validateLeafNodeKeyPackage(
      generated.publicPackage.leafNode,
      undefined,
      false,
      defaultLifetimeConfig,
      impl.signature,
    )
    expect(error).toBeUndefined()
    expect(generated.publicPackage.leafNode.capabilities.extensions).toStrictEqual([...greaseValues])
    expect(capabilities.extensions).toStrictEqual(extensionsBefore)
  },
)

test.each(["update", "commit"] as const)(
  "%s construction retains GREASE support when capabilities are replaced",
  async (source) => {
    const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
    const generated = await generateKeyPackage({
      cipherSuite: impl,
      credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("alice") },
      leafNodeExtensions: greaseExtensions({ probabilityPerGreaseValue: 1 }),
    })
    const capabilities = { ...generated.publicPackage.leafNode.capabilities, extensions: [0xfafa, greaseValues[0]] }
    const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
    const state = await createGroup({
      context,
      groupId: new TextEncoder().encode("grease"),
      keyPackage: generated.publicPackage,
      privateKeyPackage: generated.privatePackage,
    })
    const params = {
      context,
      state,
      leafNodePatch: { capabilities },
      wireAsPublicMessage: true,
    }
    const message =
      source === "update" ? (await createUpdateProposal(params)).message : (await createCommit(params)).commit
    if (message.wireformat !== wireformats.mls_public_message) throw new Error("Expected public message")
    const content = message.publicMessage.content
    const leaf =
      "commit" in content
        ? content.commit.path?.leafNode
        : "proposal" in content && "update" in content.proposal
          ? content.proposal.update.leafNode
          : undefined
    if (leaf === undefined) throw new Error("Expected updated LeafNode")
    expect(leaf.capabilities.extensions).toStrictEqual([0xfafa, ...greaseValues])
    expect(
      await verifyLeafNodeSignature(leaf, state.groupContext.groupId, state.privatePath.leafIndex, impl.signature),
    ).toBe(true)
    expect(capabilities.extensions).toStrictEqual([0xfafa, greaseValues[0]])
  },
)
