import type { ExpectStatic } from "vitest"
import json from "../../test_vectors/messages.json"

import { hexToBytes } from "@noble/ciphers/utils.js"
import { mlsMessageDecoder, mlsMessageEncoder } from "../../src/message.js"
import { commitDecoder, commitEncoder } from "../../src/commit.js"
import { contentTypes } from "../../src/contentType.js"
import { Encoder, encode } from "../../src/codec/tlsEncoder.js"
import { Decoder } from "../../src/codec/tlsDecoder.js"
import {
  addDecoder,
  externalInitDecoder,
  groupContextExtensionsDecoder,
  pskDecoder,
  reinitDecoder,
  removeDecoder,
  updateDecoder,
  addEncoder,
  externalInitEncoder,
  groupContextExtensionsEncoder,
  pskEncoder,
  reinitEncoder,
  removeEncoder,
  updateEncoder,
} from "../../src/proposal.js"
import { ratchetTreeDecoder, ratchetTreeEncoder } from "../../src/ratchetTree.js"
import { groupSecretsDecoder, groupSecretsEncoder } from "../../src/groupSecrets.js"
import { wireformats } from "../../src/wireformat.js"

test.concurrent.for(json.map((x, index) => [index, x] as const))(
  `messages test vectors %i`,
  ([_index, x], { expect }) => {
    codecRoundtrip(x, expect)
  },
)

type Messages = {
  mls_welcome: string
  mls_group_info: string
  mls_key_package: string
  ratchet_tree: string
  group_secrets: string
  add_proposal: string
  update_proposal: string
  remove_proposal: string
  pre_shared_key_proposal: string
  re_init_proposal: string
  external_init_proposal: string
  group_context_extensions_proposal: string
  commit: string
  public_message_application: string
  public_message_proposal: string
  public_message_commit: string
  private_message: string
}

function codecRoundtrip(msgs: Messages, expect: ExpectStatic) {
  welcome(msgs.mls_welcome, expect)
  groupInfo(msgs.mls_group_info, expect)
  keyPackage(msgs.mls_key_package, expect)
  ratchetTree(msgs.ratchet_tree, expect)
  groupSecrets(msgs.group_secrets, expect)
  addProposal(msgs.add_proposal, expect)
  updateProposal(msgs.update_proposal, expect)
  removeProposal(msgs.remove_proposal, expect)
  pskProposal(msgs.pre_shared_key_proposal, expect)
  reinitProposal(msgs.re_init_proposal, expect)
  externalInitProposal(msgs.external_init_proposal, expect)
  groupContextExtension(msgs.group_context_extensions_proposal, expect)
  commit(msgs.commit, expect)
  publicMessageApplication(msgs.public_message_application, expect)
  publicMessageCommit(msgs.public_message_commit, expect)
  publicMessageProposal(msgs.public_message_proposal, expect)
  privateMessage(msgs.private_message, expect)
}

function welcome(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const mlsWelcome = mlsMessageDecoder(inputBytes, 0)

  if (mlsWelcome === undefined || mlsWelcome[0].wireformat !== wireformats.mls_welcome) {
    throw new Error("could not decode mls welcome")
  } else {
    const reEncoded = encode(mlsMessageEncoder, mlsWelcome[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

function privateMessage(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const p = mlsMessageDecoder(inputBytes, 0)

  if (p === undefined || p[0].wireformat !== wireformats.mls_private_message) {
    throw new Error("could not decode mls private message")
  } else {
    const reEncoded = encode(mlsMessageEncoder, p[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

function groupInfo(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const gi = mlsMessageDecoder(inputBytes, 0)

  if (gi === undefined || gi[0].wireformat !== wireformats.mls_group_info) {
    throw new Error("could not decode mls_group_info")
  } else {
    const reEncoded = encode(mlsMessageEncoder, gi[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

function keyPackage(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const kp = mlsMessageDecoder(inputBytes, 0)

  if (kp === undefined || kp[0].wireformat !== wireformats.mls_key_package) {
    throw new Error("could not decode mls_key_package")
  } else {
    const reEncoded = encode(mlsMessageEncoder, kp[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

function publicMessageApplication(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const p = mlsMessageDecoder(inputBytes, 0)

  if (p === undefined || p[0].wireformat !== wireformats.mls_public_message) {
    throw new Error("could not decode mls_public_message")
  } else {
    expect(p[0].publicMessage.content.contentType).toBe(contentTypes.application)
    const reEncoded = encode(mlsMessageEncoder, p[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

function publicMessageProposal(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const p = mlsMessageDecoder(inputBytes, 0)

  if (p === undefined || p[0].wireformat !== wireformats.mls_public_message) {
    throw new Error("could not decode mls_public_message")
  } else {
    expect(p[0].publicMessage.content.contentType).toBe(contentTypes.proposal)
    const reEncoded = encode(mlsMessageEncoder, p[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

function publicMessageCommit(s: string, expect: ExpectStatic) {
  const inputBytes = hexToBytes(s)
  const p = mlsMessageDecoder(inputBytes, 0)

  if (p === undefined || p[0].wireformat !== wireformats.mls_public_message) {
    throw new Error("could not decode mls_public_message")
  } else {
    expect(p[0].publicMessage.content.contentType).toBe(contentTypes.commit)
    const reEncoded = encode(mlsMessageEncoder, p[0])
    expect(reEncoded).toStrictEqual(inputBytes)
  }
}

//const keyPackage = createTest(encodeKeyPackage, keyPackageDecoder, '')
const commit = createTest(commitEncoder, commitDecoder, "commit")
const groupSecrets = createTest(groupSecretsEncoder, groupSecretsDecoder, "group_secrets")
const ratchetTree = createTest(ratchetTreeEncoder, ratchetTreeDecoder, "ratchet_tree")
const updateProposal = createTest(updateEncoder, updateDecoder, "update_proposal")
const addProposal = createTest(addEncoder, addDecoder, "add_proposal")
const pskProposal = createTest(pskEncoder, pskDecoder, "pre_shared_key_proposal")
const removeProposal = createTest(removeEncoder, removeDecoder, "remove_proposal")
const reinitProposal = createTest(reinitEncoder, reinitDecoder, "re_init_proposal")
const externalInitProposal = createTest(externalInitEncoder, externalInitDecoder, "external_init_proposal")
const groupContextExtension = createTest(
  groupContextExtensionsEncoder,
  groupContextExtensionsDecoder,
  "group_context_extensions_proposal",
)

function createTest<T>(enc: Encoder<T>, dec: Decoder<T>, typeName: string): (s: string, expect: ExpectStatic) => void {
  return (s, expect) => {
    const inputBytes = hexToBytes(s)
    const decoded = dec(inputBytes, 0)

    if (decoded === undefined) {
      throw new Error(`could not decode ${typeName}`)
    } else {
      const reEncoded = encode(enc, decoded[0])
      expect(reEncoded).toStrictEqual(inputBytes)
    }
  }
}
