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
import {
  generateKeyPackage,
  generateKeyPackageWithKey,
  keyPackageTBSEncoder,
  verifyKeyPackage,
} from "../src/keyPackage.js"
import { defaultLifetimeConfig } from "../src/lifetimeConfig.js"
import { greaseCapabilities, greaseExtensions } from "../src/grease.js"
import { verifyLeafNodeSignature } from "../src/leafNode.js"
import { defaultExtensionTypes } from "../src/defaultExtensionType.js"
import { createGroup } from "../src/clientState.js"
import { createUpdateProposal } from "../src/createMessage.js"
import { createCommit } from "../src/createCommit.js"
import { unsafeTestingAuthenticationService } from "../src/authenticationService.js"
import { wireformats } from "../src/wireformat.js"
import { processKeyPackage } from "../src/processMessages.js"
import { signWithLabel } from "../src/crypto/signature.js"
import { encode } from "../src/codec/tlsEncoder.js"
import { defaultProposalTypes } from "../src/defaultProposalType.js"

test.each([false, true])("outer KeyPackage GREASE is advertised (explicit capabilities: %s)", async (explicit) => {
  const extensions = greaseExtensions({ probabilityPerGreaseValue: 1 })
  const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const capabilities = explicit ? { ...defaultCapabilities(), extensions: [] } : undefined
  const { publicPackage } = await generateKeyPackageWithKey({
    cipherSuite: impl,
    signatureKeyPair: await impl.signature.keygen(),
    credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode("alice") },
    capabilities,
    extensions,
  })
  expect(publicPackage.extensions).toStrictEqual(extensions)
  expect(publicPackage.leafNode.extensions).toStrictEqual([])
  expect(publicPackage.leafNode.capabilities.extensions).toStrictEqual([...greaseValues])
  if (capabilities !== undefined) expect(capabilities.extensions).toStrictEqual([])
})

test.each([greaseValues[0], 0xfafa])("rejects unadvertised outer KeyPackage extension %i", async (extensionType) => {
  const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")
  const context = { cipherSuite: impl, authService: unsafeTestingAuthenticationService }
  const [alice, bob] = await Promise.all(
    ["alice", "bob"].map((identity) =>
      generateKeyPackage({
        cipherSuite: impl,
        credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(identity) },
        capabilities: { ...defaultCapabilities(), extensions: [] },
      }),
    ),
  )
  const state = await createGroup({
    context,
    groupId: new TextEncoder().encode("outer-keypackage-extension"),
    keyPackage: alice!.publicPackage,
    privateKeyPackage: alice!.privatePackage,
  })
  const tbs = {
    ...bob!.publicPackage,
    extensions: [makeCustomExtension({ extensionType, extensionData: new Uint8Array() })],
  }
  const keyPackage = {
    ...tbs,
    signature: await signWithLabel(
      bob!.privatePackage.signaturePrivateKey,
      "KeyPackageTBS",
      encode(keyPackageTBSEncoder, tbs),
      impl.signature,
    ),
  }
  expect(await verifyKeyPackage(keyPackage, impl.signature)).toBe(true)
  expect(keyPackage.leafNode.capabilities.extensions).toStrictEqual([])
  const error = "KeyPackage contains extension not listed in capabilities"
  await expect(processKeyPackage({ context, state, keyPackage })).rejects.toThrow(error)
  await expect(
    createCommit({
      context,
      state,
      extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage } }],
    }),
  ).rejects.toThrow(error)

  const advertised = await generateKeyPackage({
    cipherSuite: impl,
    credential: bob!.publicPackage.leafNode.credential,
    capabilities: { ...bob!.publicPackage.leafNode.capabilities, extensions: [extensionType] },
    extensions: tbs.extensions,
  })
  const add = await processKeyPackage({ context, state, keyPackage: advertised.publicPackage })
  const accepted = await createCommit({ context, state, extraProposals: [add] })
  expect(accepted.newState.ratchetTree).toHaveLength(3)
})

test("default capabilities advertise non-default LeafNode extensions", () => {
  const leafNodeExtensions: LeafNodeExtension[] = [
    { extensionType: defaultExtensionTypes.application_id, extensionData: new Uint8Array() },
    ...greaseExtensions({ probabilityPerGreaseValue: 1 }),
    makeCustomExtension({ extensionType: 0xfafa, extensionData: new Uint8Array() }),
  ]
  expect(defaultCapabilities(leafNodeExtensions).extensions).toStrictEqual([...greaseValues, 0xfafa])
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
