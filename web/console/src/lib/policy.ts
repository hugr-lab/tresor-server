// The policy as the console shows it (spec 042): administrators of every secret or of some types, and the types a
// use-by-type rule may name.
import type { AdminEntry } from './types'

/** an administrator as one line: its principal, its issuer when pinned, its types when of some only */
export function adminText(a: AdminEntry): string {
  if (typeof a === 'string') return a
  let text = a.principal
  if (a.issuer) text += ` from ${a.issuer}`
  if (a.types) text += ` · types ${a.types.join(', ')}`
  return text
}

/** the service's own types: a rule names none (a service login's use is its own grants'; a key record is granted to no one) */
const ownTypes = ['tresor_service_login', 'tresor_unwrap_key']

/** whether a rule may name the type: a secret type as clients send it - lower case, no whitespace - and none of the
 * service's own */
export function ruleType(type: string): boolean {
  return type !== '' && type === type.toLowerCase() && !/\s/.test(type) && !ownTypes.includes(type)
}
