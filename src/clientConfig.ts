import { defaultKeyPackageEqualityConfig, KeyPackageEqualityConfig } from "./keyPackageEqualityConfig.js"
import { defaultKeyRetentionConfig, KeyRetentionConfig } from "./keyRetentionConfig.js"
import { defaultLifetimeConfig, LifetimeConfig } from "./lifetimeConfig.js"
import { defaultPaddingConfig, PaddingConfig } from "./paddingConfig.js"
import { defaultMaxConcurrentCryptoOperations } from "./util/cryptoConcurrency.js"

/** @public */
export interface ClientConfig {
  keyRetentionConfig: KeyRetentionConfig
  lifetimeConfig: LifetimeConfig
  keyPackageEqualityConfig: KeyPackageEqualityConfig
  paddingConfig: PaddingConfig
  maxConcurrentCryptoOperations?: number
  /**
   * Non-default proposal types whose "Path Required" value is N (RFC 9420 Section 17.4),
   * for example AppDataUpdate and AppEphemeral in draft-ietf-mls-extensions.
   * All other non-default types are treated as requiring a path.
   */
  pathNotRequiredProposalTypes?: readonly number[]
}

export const defaultClientConfig = {
  keyRetentionConfig: defaultKeyRetentionConfig,
  lifetimeConfig: defaultLifetimeConfig,
  keyPackageEqualityConfig: defaultKeyPackageEqualityConfig,
  paddingConfig: defaultPaddingConfig,
  maxConcurrentCryptoOperations: defaultMaxConcurrentCryptoOperations,
} satisfies ClientConfig
