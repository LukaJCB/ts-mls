import type { ExpectStatic } from "vitest"
import { createGroup, joinGroup, type ClientState } from "../../src/clientState.js"
import { type ClientConfig, defaultClientConfig } from "../../src/clientConfig.js"
import { ciphersuites } from "../../src/crypto/ciphersuite.js"
import { getCiphersuiteImpl } from "../../src/crypto/getCiphersuiteImpl.js"
import { generateKeyPackage } from "../../src/keyPackage.js"
import type { Proposal, ProposalAdd } from "../../src/proposal.js"
import type { Capabilities } from "../../src/capabilities.js"
import { unsafeTestingAuthenticationService } from "../../src/index.js"
import { ValidationError } from "../../src/mlsError.js"
import { protocolVersions } from "../../src/protocolVersion.js"
import { defaultCredentialTypes } from "../../src/defaultCredentialType.js"
import { defaultProposalTypes } from "../../src/defaultProposalType.js"
import { wireformats } from "../../src/wireformat.js"
import {
  createCommitEnsureNoMutation,
  processMessageEnsureNoMutation,
  testEveryoneCanMessageEveryone,
} from "./common.js"

const pathNotRequiredType = 0xf0a8
const otherType = 0xf0a9

const pathNotRequired: Proposal = { proposalType: pathNotRequiredType, proposalData: new Uint8Array([1, 2, 3]) }
const other: Proposal = { proposalType: otherType, proposalData: new Uint8Array([4, 5, 6]) }

const clientConfig: ClientConfig = { ...defaultClientConfig, pathNotRequiredProposalTypes: [pathNotRequiredType] }

const impl = await getCiphersuiteImpl("MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519")

const capabilities: Capabilities = {
  extensions: [],
  credentials: [defaultCredentialTypes.basic],
  proposals: [pathNotRequiredType, otherType],
  versions: [protocolVersions.mls10],
  ciphersuites: [ciphersuites.MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519],
}

function context(config?: ClientConfig) {
  return { cipherSuite: impl, authService: unsafeTestingAuthenticationService, clientConfig: config }
}

function keyPackage(name: string) {
  return generateKeyPackage({
    credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(name) },
    capabilities,
    cipherSuite: impl,
  })
}

async function addCharlie(): Promise<ProposalAdd> {
  const charlie = await keyPackage("charlie")
  return { proposalType: defaultProposalTypes.add, add: { keyPackage: charlie.publicPackage } }
}

async function aliceAndBob(): Promise<[ClientState, ClientState]> {
  const alice = await keyPackage("alice")
  const bob = await keyPackage("bob")

  const group = await createGroup({
    context: context(),
    groupId: new TextEncoder().encode("group1"),
    keyPackage: alice.publicPackage,
    privateKeyPackage: alice.privatePackage,
  })

  const { newState: aliceGroup, welcome } = await createCommitEnsureNoMutation({
    context: context(),
    state: group,
    extraProposals: [{ proposalType: defaultProposalTypes.add, add: { keyPackage: bob.publicPackage } }],
  })

  const bobGroup = await joinGroup({
    context: context(),
    welcome: welcome!.welcome,
    keyPackage: bob.publicPackage,
    privateKeys: bob.privatePackage,
    ratchetTree: aliceGroup.ratchetTree,
  })

  return [aliceGroup, bobGroup]
}

async function commitAsAlice(state: ClientState, extraProposals: Proposal[], config?: ClientConfig) {
  const result = await createCommitEnsureNoMutation({
    context: context(config),
    state,
    extraProposals,
    wireAsPublicMessage: true,
  })

  if (result.commit.wireformat !== wireformats.mls_public_message) throw new Error("Expected public message")
  const content = result.commit.publicMessage.content
  if (!("commit" in content)) throw new Error("Expected commit")

  return { ...result, path: content.commit.path }
}

async function commitWithoutPathIsAccepted(proposals: Proposal[], expect: ExpectStatic) {
  const [aliceGroup, bobGroup] = await aliceAndBob()

  const { commit, newState, path } = await commitAsAlice(aliceGroup, proposals, clientConfig)
  expect(path).toBeUndefined()

  const processed = await processMessageEnsureNoMutation({
    context: context(clientConfig),
    state: bobGroup,
    message: commit,
  })

  await testEveryoneCanMessageEveryone([newState, processed.newState], impl, expect)
}

test.concurrent("Commit with only a path-not-required custom proposal omits the path", async ({ expect }) => {
  await commitWithoutPathIsAccepted([pathNotRequired], expect)
})

test.concurrent("Commit with an add and a path-not-required custom proposal omits the path", async ({ expect }) => {
  await commitWithoutPathIsAccepted([await addCharlie(), pathNotRequired], expect)
})

test.concurrent("Custom proposal types that are not listed still require a path", async ({ expect }) => {
  const [aliceGroup, bobGroup] = await aliceAndBob()

  expect((await commitAsAlice(aliceGroup, [pathNotRequired])).path).toBeDefined()
  expect((await commitAsAlice(aliceGroup, [other], clientConfig)).path).toBeDefined()
  expect((await commitAsAlice(aliceGroup, [pathNotRequired, other], clientConfig)).path).toBeDefined()

  const { commit } = await commitAsAlice(aliceGroup, [pathNotRequired], clientConfig)
  await expect(
    processMessageEnsureNoMutation({ context: context(), state: bobGroup, message: commit }),
  ).rejects.toThrow(new ValidationError("Update path is required"))
})

test.concurrent("Listing a default proposal type doesn't make its path optional", async ({ expect }) => {
  const [aliceGroup] = await aliceAndBob()

  const { path } = await commitAsAlice(
    aliceGroup,
    [{ proposalType: defaultProposalTypes.remove, remove: { removed: 1 } }],
    { ...defaultClientConfig, pathNotRequiredProposalTypes: [defaultProposalTypes.remove] },
  )

  expect(path).toBeDefined()
})
