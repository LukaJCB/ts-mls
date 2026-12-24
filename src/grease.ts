import { Capabilities } from "./capabilities.js"

import { CiphersuiteId } from "./crypto/ciphersuite.js"
import { CustomExtension, LeafNodeExtension } from "./extension.js"
import { greaseValues } from "./greaseValues.js"

/** @public */
export interface GreaseConfig {
  probabilityPerGreaseValue: number
}

export const defaultGreaseConfig = {
  probabilityPerGreaseValue: 0.1,
}

function grease(greaseConfig: GreaseConfig): number[] {
  return greaseValues.filter(() => greaseConfig.probabilityPerGreaseValue > Math.random())
}

function greaseCiphersuites(greaseConfig: GreaseConfig): CiphersuiteId[] {
  return grease(greaseConfig).map((n) => n as CiphersuiteId)
}

function greaseCredentials(greaseConfig: GreaseConfig): number[] {
  return grease(greaseConfig)
}

/** @public */
export function greaseExtensions(greaseConfig: GreaseConfig): CustomExtension[] {
  return grease(greaseConfig).map((n) => ({ extensionType: n, extensionData: new Uint8Array() }) as CustomExtension)
}

/** Reflect existing GREASE leaf extensions in capabilities without selecting new GREASE values. */
export function capabilitiesWithLeafNodeGrease(
  capabilities: Capabilities,
  extensions: LeafNodeExtension[],
): Capabilities {
  const types = extensions
    .filter((extension) => greaseValues.some((value) => value === extension.extensionType))
    .map((extension) => extension.extensionType)
  return { ...capabilities, extensions: [...new Set([...capabilities.extensions, ...types])] }
}

/** @public */
export function greaseCapabilities(config: GreaseConfig, capabilities: Capabilities): Capabilities {
  return {
    ciphersuites: [...capabilities.ciphersuites, ...greaseCiphersuites(config)],
    credentials: [...capabilities.credentials, ...greaseCredentials(config)],
    extensions: [...new Set([...capabilities.extensions, ...grease(config)])],
    proposals: [...capabilities.proposals, ...grease(config)],
    versions: capabilities.versions,
  }
}
