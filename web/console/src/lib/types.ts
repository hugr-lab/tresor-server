// The shapes the console reads: the protocol's (duckdb-secrets/1) and the console's own (/admin/v1, spec 010).

export type Verb = 'use' | 'update' | 'delete' | 'annotate' | 'grant'

export interface Descriptor {
  name: string
  type: string
  provider: string
  scope: string[]
  comment: string
  owner: string
  created_at: string
  updated_at: string
  version: string
  dynamic: boolean
  permissions: Verb[]
}

export interface VariableDescriptor {
  name: string
  comment: string
  owner: string
  created_at: string
  updated_at: string
  version: string
  sensitive: boolean
  permissions: Verb[]
}

export interface Grant {
  id: string
  principal: string
  verbs: string[]
}

export interface ShapeParam {
  name: string
  type: string
  redacted: boolean
  reference?: string
  value?: unknown // only asked for (values=1), only for a parameter neither secret nor a reference
}

export interface Shape {
  name: string
  kind: 'secret' | 'variable'
  version: string
  type?: string
  provider?: string
  params: ShapeParam[]
  descriptor?: Descriptor // a secret's: a record never listed (a service login, a key record) is opened by its name
}

export interface Source {
  name: string
  kind: 'vault' | 'azkv' | 'k8s' | string
  named: boolean
  connection: string
  allow: string[]
  cache_ttl: string
}

/** one of policy.admins: a principal (an administrator of every secret, from any issuer), or a mapping - pinned to
 * its issuer, and with types (spec 042) an administrator of the secrets of those types only */
export type AdminEntry = string | { principal: string; issuer?: string; types?: string[] }

/** a use-by-type rule (spec 042): its grants give use on every secret of the type */
export interface TypeRule {
  type: string
  grants: Grant[]
  version: number
  updated_at: string
}

export interface ServiceInfo {
  version: string
  protocol: string
  environment: string
  capabilities: string[]
  state: string
  kek: { kind: string; current?: string; error?: string; previous?: { kind: string; key: string }[] } // previous: spec 011
  issuers: { issuer: string; audience: string; client_id?: string; exchange?: { client_id: string; client_auth: string }; sessions?: { audience: string; exchange?: { client_id: string; client_auth: string } } }[]
  sources: Source[]
  policy: { admins: AdminEntry[]; actors: { principal: string; verbs: string[]; issuer?: string }[] }
  audit: string
  ready: { ready: boolean; checks: Record<string, string> }
  data_keys?: boolean // spec 019: the store keeps data keys - their state at /admin/v1/data-keys
}

/** the data keys' state (spec 019): when reseal is due; ages in seconds */
export interface DataKeysInfo {
  stored: number
  active_age: number
  oldest_age: number
  rows_behind: number
  unused: number
}

export interface Whoami {
  issuer: string
  subject: string
  name?: string // for people to read (tresor spec 041): never an identity
  roles: string[]
  actor: string | null
  expires_at: string
  permissions: { create: boolean | string[] | { types: string[] } } // types: an administrator of some (spec 042)
}

export interface Finding {
  kind: 'secret' | 'variable'
  name: string
  param: string
  reason: string
}

export interface Problem {
  type: string
  title: string
  status: number
  detail: string
}
