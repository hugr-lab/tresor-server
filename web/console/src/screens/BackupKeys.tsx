// Backup keys (spec 039): the SQL Server certificates' keys the service holds sealed, to unwrap a backup's key for
// whoever may use a secret that names them. Listed by version, never a key; imported from the administrator's
// files (read here, sent once, never kept); deleted - a key or one version - by typing the name.
import { useEffect, useRef, useState, type FormEvent } from 'react'
import { DatabaseBackup } from 'lucide-react'
import { useApp, useLoad } from '../context'
import { ApiError, seg } from '../lib/api'
import { ago } from '../lib/time'
import { importBody, usedBy, type ImportAnswer, type UnwrapKey } from '../lib/unwrapkeys'
import { Banner, Empty, ErrorState, PageTitle, Skeleton, useToast } from '../components/ui'

async function bytesOf(file: File): Promise<Uint8Array> {
  return new Uint8Array(await file.arrayBuffer())
}

export function BackupKeys() {
  const { api } = useApp()
  const keys = useLoad(() => api.get<UnwrapKey[]>('/admin/v1/unwrap-keys').then((r) => r.data), [api])
  const [deleting, setDeleting] = useState<{ key: UnwrapKey; version?: number } | null>(null)
  return (
    <>
      <PageTitle eyebrow="Administration" title="Backup keys">
        <span className="pb-1 text-muted">
          SQL Server certificates' private keys, sealed in the service: a backup's key is unwrapped here for whoever may
          use an <span className="font-mono">mssql_backup_key</span> secret that names them - the private key never leaves the service.
        </span>
      </PageTitle>
      <ImportForm known={(keys.data ?? []).map((k) => k.name)} onDone={keys.reload} />
      {keys.error != null && <ErrorState error={keys.error} onRetry={keys.reload} />}
      {keys.loading && !keys.data && <Skeleton rows={3} />}
      {keys.data && keys.data.length === 0 && (
        <Empty icon={<DatabaseBackup size={36} />} title="No backup keys">
          <span className="text-muted">Import a certificate and its key above, or with <span className="font-mono">tresor-server unwrap-key import</span> on the service's host.</span>
        </Empty>
      )}
      {(keys.data ?? []).map((k) => (
        <section key={k.name} aria-label={k.name} className="flex flex-col gap-2.5 rounded-lg border border-line bg-surface p-5">
          <div className="flex items-center gap-2.5">
            <h2 className="m-0 font-mono text-[18px] font-medium">{k.name}</h2>
            <span className="text-[13px] text-muted">mint+unwrap://key/{k.name}</span>
            <span className="ml-auto text-[13px] text-muted">used by {k.referenced_by.length ? k.referenced_by.join(', ') : 'no secret'}</span>
            <button type="button" className="btn-danger py-1 text-[13px]" onClick={() => setDeleting({ key: k })}>Delete</button>
          </div>
          <div className="overflow-x-auto rounded-md border border-line">
            <table className="w-full min-w-[640px] border-collapse">
              <thead><tr><th className="th pl-4">Version</th><th className="th">Thumbprint</th><th className="th">Bits</th><th className="th">Created</th><th className="th">Used by</th><th className="th"><span className="sr-only">Delete</span></th></tr></thead>
              <tbody>
                {k.versions.map((v) => (
                  <tr key={v.version} className="border-t border-line">
                    <td className="td pl-4">{v.version}</td>
                    <td className="td font-mono text-[12px]">{v.thumbprint}</td>
                    <td className="td">{v.bits}</td>
                    <td className="td text-[13px] text-muted" title={v.created_at}>{ago(v.created_at)}</td>
                    <td className="td font-mono text-[12px] text-muted">{v.referenced_by.join(', ') || '—'}</td>
                    <td className="td text-right">
                      {k.versions.length > 1 && (
                        <button type="button" className="btn-ghost border border-line py-1 text-[13px]"
                          onClick={() => setDeleting({ key: k, version: v.version })}>Delete version</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ))}
      <Banner tone="info">
        A secret unwraps with a key as <span className="font-mono">unwrap 'mint+unwrap://key/&lt;name&gt;'</span> beside its
        certificates; only the versions of those certificates serve it. Rotating a certificate is a new version here and the
        new certificate added to the secret; delete an old version once no kept backup needs it.
      </Banner>
      <ConfirmKeyDelete target={deleting} onClose={() => setDeleting(null)} onDone={keys.reload} />
    </>
  )
}

/** the import: a name (an existing one gets a new version), the certificate, its key and the key's password */
function ImportForm({ known, onDone }: { known: string[]; onDone: () => void }) {
  const { api } = useApp()
  const toast = useToast()
  const [name, setName] = useState('')
  const [password, setPassword] = useState('')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  const cert = useRef<HTMLInputElement>(null)
  const key = useRef<HTMLInputElement>(null)
  const exists = known.includes(name.trim())
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const certFile = cert.current?.files?.[0]
    const keyFile = key.current?.files?.[0]
    if (!name.trim() || !certFile || !keyFile) return
    setBusy(true)
    setError(null)
    let body: ReturnType<typeof importBody> | undefined
    try {
      body = importBody(name, await bytesOf(certFile), await bytesOf(keyFile), password)
      const r = await api.call<ImportAnswer>('POST', '/admin/v1/unwrap-keys', body)
      toast(r.data.created ? `${r.data.name} imported (${r.data.thumbprint})` : `${r.data.name}: version ${r.data.version} added (${r.data.thumbprint})`)
      setName('')
      onDone()
    } catch (err) {
      setError(err)
    } finally {
      // nothing of the key stays: the password, the files and the body go
      setPassword('')
      if (cert.current) cert.current.value = ''
      if (key.current) key.current.value = ''
      if (body) body.key = body.password = body.certificate = ''
      setBusy(false)
    }
  }
  return (
    <form aria-label="Import a key" onSubmit={submit} className="flex flex-col gap-3 rounded-lg bg-soft p-5">
      <strong>Import a key</strong>
      <div className="flex flex-wrap items-end gap-3">
        <label className="flex flex-col gap-1.5 text-[13px] font-semibold">
          Name
          <input className="input font-mono" value={name} onChange={(e) => setName(e.target.value)} placeholder="backup-2026" required />
        </label>
        <label className="flex flex-col gap-1.5 text-[13px] font-semibold">
          Certificate (.cer, .pem)
          <input ref={cert} type="file" accept=".cer,.crt,.der,.pem" required />
        </label>
        <label className="flex flex-col gap-1.5 text-[13px] font-semibold">
          Private key (.pvk, .pfx, .p12, .pem)
          <input ref={key} type="file" accept=".pvk,.pfx,.p12,.pem,.key" required />
        </label>
        <label className="flex flex-col gap-1.5 text-[13px] font-semibold">
          The key's password
          <input className="input" type="password" autoComplete="off" value={password} onChange={(e) => setPassword(e.target.value)} />
        </label>
        <button type="submit" className="btn-primary" disabled={busy || !name.trim()}>{exists ? 'Add a version' : 'Import'}</button>
      </div>
      <span className="text-[13px] text-muted">
        {exists
          ? `${name.trim()} exists: this certificate is added to it as a new version.`
          : 'An existing name gets the certificate as a new version.'}{' '}
        The files go from this browser to the service over TLS, once; the service keeps the key normalised and sealed,
        never the file as sent nor the password.
      </span>
      {error != null && <ErrorState error={error} />}
    </form>
  )
}

/** a key's or a version's delete: the name typed; refused while a secret uses it unless forced */
function ConfirmKeyDelete({ target, onClose, onDone }: {
  target: { key: UnwrapKey; version?: number } | null; onClose: () => void; onDone: () => void
}) {
  const { api } = useApp()
  const toast = useToast()
  const dialog = useRef<HTMLDialogElement>(null)
  const [typed, setTyped] = useState('')
  const [force, setForce] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>(null)
  useEffect(() => {
    if (target) {
      setTyped('')
      setForce(false)
      setError(null)
      dialog.current?.showModal()
    } else dialog.current?.close()
  }, [target])
  const name = target?.key.name ?? ''
  const what = target?.version !== undefined ? `version ${target.version} of ${name}` : name
  const users = target ? usedBy(target.key, target.version) : []
  const conflict = error instanceof ApiError && error.status === 409
  return (
    <dialog ref={dialog} onClose={onClose} aria-labelledby="key-delete-title"
      className="w-[560px] max-w-full rounded-lg border border-line bg-surface p-7 text-ink">
      <div className="flex flex-col gap-3.5">
        <strong id="key-delete-title" className="text-[18px]">Delete <span className="font-mono">{what}</span>?</strong>
        <span className="text-muted">
          Backups encrypted with {target?.version !== undefined ? 'this certificate' : 'its certificates'} can no longer be
          read through the service. This cannot be undone.
          {users.length > 0 && <> Used by <span className="font-mono">{users.join(', ')}</span>.</>}
        </span>
        <label className="flex flex-col gap-1.5 text-[13px] font-semibold">
          Type the name to confirm
          <input className="input font-mono" value={typed} onChange={(e) => setTyped(e.target.value)} autoFocus />
        </label>
        {(users.length > 0 || conflict) && (
          <label className="flex items-center gap-2 text-[13px]">
            <input type="checkbox" checked={force} onChange={(e) => setForce(e.target.checked)} />
            Delete it even while secrets use it
          </label>
        )}
        {error != null && <ErrorState error={error} />}
        <div className="flex justify-end gap-2">
          <button type="button" className="btn-secondary" onClick={onClose}>Cancel</button>
          <button type="button" className="btn-danger-fill" disabled={typed !== name || busy}
            onClick={async () => {
              if (!target) return
              setBusy(true)
              setError(null)
              try {
                const path = `/admin/v1/unwrap-keys/${seg(name)}` + (target.version !== undefined ? `/versions/${target.version}` : '')
                await api.call('DELETE', path + (force ? '?force=true' : ''))
                toast(`${what} deleted`)
                onClose()
                onDone()
              } catch (e) {
                setError(e)
              } finally {
                setBusy(false)
              }
            }}>
            Delete
          </button>
        </div>
      </div>
    </dialog>
  )
}
