import { proposalEncoder, proposalDecoder, Proposal } from "../../src/proposal.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { ciphersuites } from "../../src/crypto/ciphersuite.js"
import { protocolVersions } from "../../src/protocolVersion.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { createRoundtripTest } from "./roundtrip.js"
import { leafNodeSources } from "../../src/leafNodeSource.js"
import { greaseValues } from "../../src/greaseValues.js"
import { makeCustomExtension } from "../../src/extension.js"
import { encode } from "../../src/codec/tlsEncoder.js"

const dummyProposalAdd: Proposal = {
  proposalType: defaultProposalTypes.add,
  add: {
    keyPackage: {
      version: protocolVersions.mls10,
      cipherSuite: ciphersuites.MLS_256_XWING_AES256GCM_SHA512_Ed25519,
      initKey: new Uint8Array([]),
      leafNode: {
        hpkePublicKey: new Uint8Array([]),
        signaturePublicKey: new Uint8Array([]),
        credential: { credentialType: defaultCredentialTypes.basic, identity: new Uint8Array([]) },
        capabilities: {
          versions: [],
          ciphersuites: [],
          extensions: [],
          proposals: [],
          credentials: [],
        },
        leafNodeSource: leafNodeSources.key_package,
        lifetime: { notBefore: 0n, notAfter: 0n },
        extensions: [],
        signature: new Uint8Array([]),
      },
      extensions: [],
      signature: new Uint8Array([]),
    },
  },
}

const dummyProposalRemove: Proposal = {
  proposalType: defaultProposalTypes.remove,
  remove: { removed: 42 },
}

describe("Proposal roundtrip", () => {
  const roundtrip = createRoundtripTest(proposalEncoder, proposalDecoder)

  test.each(greaseValues)(
    "rejects a GroupContextExtensions proposal containing GREASE extension %i",
    (extensionType) => {
      const bytes = encode(proposalEncoder, {
        proposalType: defaultProposalTypes.group_context_extensions,
        groupContextExtensions: {
          extensions: [makeCustomExtension({ extensionType, extensionData: new Uint8Array() })],
        },
      })
      expect(proposalDecoder(bytes, 0)).toBeUndefined()
    },
  )

  test.each([0xf000, 0xfafa])("roundtrips custom proposal %i", (proposalType) => {
    roundtrip({ proposalType, proposalData: new Uint8Array([1, 2, 3]) })
  })

  test("does not reinterpret a truncated Remove as a custom proposal", () => {
    expect(proposalDecoder(new Uint8Array([0, defaultProposalTypes.remove, 0]), 0)).toBeUndefined()
  })

  test("roundtrips add", () => {
    roundtrip(dummyProposalAdd)
  })

  test("roundtrips remove", () => {
    roundtrip(dummyProposalRemove)
  })
})
