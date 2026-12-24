import { Capabilities } from "./capabilities.js"
import { defaultCredentialTypes } from "./defaultCredentialType.js"
import { ciphersuites } from "./crypto/ciphersuite.js"
import { greaseCapabilities, defaultGreaseConfig } from "./grease.js"
import { protocolVersions } from "./protocolVersion.js"
import { LeafNodeExtension } from "./extension.js"
import { isDefaultExtensionTypeValue } from "./defaultExtensionType.js"

/** @public */
export function defaultCapabilities(leafNodeExtensions: LeafNodeExtension[] = []): Capabilities {
  return greaseCapabilities(defaultGreaseConfig, {
    versions: [protocolVersions.mls10],
    ciphersuites: Object.values(ciphersuites),
    extensions: leafNodeExtensions
      .filter((extension) => !isDefaultExtensionTypeValue(extension.extensionType))
      .map((extension) => extension.extensionType),
    proposals: [],
    credentials: Object.values(defaultCredentialTypes),
  })
}
