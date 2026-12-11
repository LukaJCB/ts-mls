import { Credential } from "./credential.js"

/** @public */
export interface AuthenticationService {
  validateCredentialBatch(batches: CredentialBatchItem[][]): Promise<AuthenticationResult>
  batchSize: number
}

/** @public */
export interface CredentialBatchItem {
  credential: Credential
  signaturePublicKey: Uint8Array
  oldCredential?: CredentialWithKey
}

/** @public */
export interface CredentialWithKey {
  credential: Credential
  signaturePublicKey: Uint8Array
}

/** @public */
export type AuthenticationResult = { kind: "ok" } | { kind: "error"; error: string }

/** @public */
export const unsafeTestingAuthenticationService: AuthenticationService = {
  async validateCredentialBatch(_batches: CredentialBatchItem[][]): Promise<AuthenticationResult> {
    return { kind: "ok" }
  },
  batchSize: 32,
}
