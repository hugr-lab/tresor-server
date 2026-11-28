// Sealed backup keys (spec 039): what the console sends to /admin/v1/unwrap-keys. The files are read in the
// browser and sent once, base64; nothing of a key or its password is kept after the request.

export interface UnwrapVersion {
  version: number
  thumbprint: string
  bits: number
  created_at: string
  referenced_by: string[]
}

export interface UnwrapKey {
  name: string
  owner: string
  created_at: string
  updated_at: string
  versions: UnwrapVersion[]
  referenced_by: string[]
}

export interface ImportAnswer {
  name: string
  version: number
  created: boolean
  thumbprint: string
  bits: number
}

/** base64 of bytes (standard, padded) */
export function toBase64(bytes: Uint8Array): string {
  let text = ''
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  return btoa(text)
}

/** a certificate as the API takes it: a PEM's text as it is, a DER as base64 */
export function certificateField(bytes: Uint8Array): string {
  const head = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(0, 64))
  return head.includes('-----BEGIN') ? new TextDecoder().decode(bytes) : toBase64(bytes)
}

/** the import's body */
export function importBody(name: string, certificate: Uint8Array, key: Uint8Array, password: string) {
  return { name: name.trim(), certificate: certificateField(certificate), key: toBase64(key), password }
}

/** what the delete of a key or a version is refused by: the secrets that use it */
export function usedBy(key: UnwrapKey, version?: number): string[] {
  if (version === undefined) return key.referenced_by
  return key.versions.find((v) => v.version === version)?.referenced_by ?? []
}
