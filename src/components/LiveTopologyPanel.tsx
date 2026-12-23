import { useMemo, useRef, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import { GlassPanel } from '@/components/ui/GlassPanel'
import type { LiveState } from '@/hooks/useLiveNetwork'
import {
  LIVE_TYPES,
  TYPE_LABEL,
  addLink,
  applyImport,
  exportLinks,
  moveHost,
  parseLinkImport,
  removeLink,
  validName,
  EMPTY_EDITS,
  INET,
  type LiveType,
} from '@/lib/liveNetwork'
import { downloadBlob, fmtDateTime } from '@/lib/utils'

interface Props {
  live: LiveState
  toast: (m: string, tone?: 'info' | 'success' | 'warn') => void
}

/** Network picker, gateway, per-host type / critical / uplink, and the link editor (add, remove, import, export). */
export function LiveTopologyPanel({ live, toast }: Props) {
  const { build, edits, setEdits, groups, netKey, group } = live
  const model = build?.model ?? null
  const gateway = build?.gateway ?? ''
  const [a, setA] = useState('')
  const [b, setB] = useState('')
  const [label, setLabel] = useState('')
  const [trust, setTrust] = useState(false)
  const [formErr, setFormErr] = useState<string | null>(null)
  const [importText, setImportText] = useState('')
  const [replaceUp, setReplaceUp] = useState(true)
  const [importMsg, setImportMsg] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const hostSet = useMemo(() => new Set(model?.assets.filter((x) => !x.virtual && x.id !== INET).map((x) => x.id) ?? []), [model])
  const nodes = useMemo(() => model?.assets.filter((x) => x.id !== INET) ?? [], [model])
  const parents = useMemo(() => nodes.filter((x) => x.type === 'router' || x.type === 'switch'), [nodes])
  const links = useMemo(() => (model ? model.links.filter((l) => l.id !== model.lockedLink) : []), [model])
  const uplinks = useMemo(() => {
    const m = new Map<string, string[]>()
    for (const l of links) {
      for (const [x, y] of [[l.source, l.target], [l.target, l.source]]) m.set(x, [...(m.get(x) ?? []), y])
    }
    return m
  }, [links])

  if (!model || !build || !group) return null

  const add = () => {
    const x = a.trim()
    const y = b.trim()
    const err = validName(x) ?? validName(y) ?? (x === y ? 'A device cannot link to itself.' : null)
    if (err) { setFormErr(err); return }
    setFormErr(null)
    setEdits((e) => addLink(e, { a: x, b: y, ...(label.trim() ? { label: label.trim().slice(0, 24) } : {}), ...(trust ? { trust: true } : {}) }, gateway, hostSet))
    setA(''); setB(''); setLabel(''); setTrust(false)
  }

  const doImport = (text: string) => {
    const r = parseLinkImport(text)
    if (!r.links.length) { setImportMsg(r.errors[0] ?? 'No links found.'); return }
    setEdits((e) => applyImport(e, r.links, gateway, hostSet, replaceUp))
    setImportMsg(`${r.links.length} link${r.links.length === 1 ? '' : 's'} imported${r.errors.length ? `, ${r.errors.length} skipped (${r.errors[0]})` : ''}.`)
    setImportText('')
    toast(`${r.links.length} link${r.links.length === 1 ? '' : 's'} imported`, 'success')
  }

  const onFile = async (f: File | undefined) => {
    if (!f) return
    if (f.size > 200_000) { setImportMsg('File too large (max 200 KB).'); return }
    doImport(await f.text())
    if (fileRef.current) fileRef.current.value = ''
  }

  const nonStar = edits.added.length + edits.removed.length
  const total = build.matched + build.estimated

  return (
    <GlassPanel
      title="Live topology"
      sub={`${group.label} · ${live.hostCount} host${live.hostCount === 1 ? '' : 's'} from your scan · ${nonStar ? `${links.length} links, edited` : 'star inferred (gateway in the middle)'}`}
      right={
        <div className="cy-topo-actions">
          <button type="button" className="cy-btn" onClick={live.refresh}>Reload scan</button>
        </div>
      }
    >
      <div className="cy-topo">
        <div className="cy-topo-bar">
          <label className="cy-field">
            <span className="cy-label">Network</span>
            <select value={netKey ?? ''} onChange={(e) => live.setNet(e.target.value)}>
              {groups.map((g) => (<option key={g.key} value={g.key}>{g.label} · {g.hosts.length} seen</option>))}
            </select>
          </label>
          <label className="cy-field">
            <span className="cy-label">Gateway (router)</span>
            <select value={gateway} onChange={(e) => setEdits((x) => ({ ...x, gateway: e.target.value, removed: [] }))}>
              {group.hosts.map((h) => (<option key={h.ip} value={h.ip}>{h.ip}{h.vendor ? ` · ${h.vendor}` : ''}</option>))}
            </select>
          </label>
          <label className="cy-check">
            <input type="checkbox" checked={live.includeOlder} onChange={(e) => live.setIncludeOlder(e.target.checked)} />
            <span>Include hosts from older scans</span>
          </label>
        </div>

        <p className="cy-note">
          {live.vulnAt
            ? <>CVE data from {fmtDateTime(live.vulnAt)}: {build.matched} of {total} hosts have matched software versions; the other {build.estimated} are estimated from open ports (capped at 35).</>
            : <>No CVE analysis yet, so every risk score is an estimate from open ports (capped at 35). Run <RouterLink to="/discovery" className="cy-link">Find vulnerabilities</RouterLink> on the Discovery page (Standard or Deep profile) for real scores.</>}
        </p>

        <div className="cy-topo-grid">
          <div className="cy-col">
            <h3 className="cy-h3">Hosts</h3>
            <div className="cy-scroll" role="region" aria-label="Hosts" tabIndex={0}>
              <table className="cy-table">
                <thead><tr><th>Host</th><th>Type</th><th title="Marks the host as protected by default">Crit.</th><th>Move behind</th></tr></thead>
                <tbody>
                  {nodes.map((n) => {
                    const isGw = n.id === gateway
                    const up = (uplinks.get(n.id) ?? []).map((u) => model.byId[u]?.hostname ?? u)
                    return (
                      <tr key={n.id}>
                        <td title={`${n.ip} · ${n.owner}`}>
                          <b>{n.hostname}</b>
                          <small>{n.hostname === n.ip ? n.owner : n.ip}{n.virtual ? ' · added' : ''}</small>
                          <small className="cy-via">{isGw ? 'gateway' : up.length ? `via ${up.join(', ')}` : 'not connected'}</small>
                        </td>
                        <td>
                          <select aria-label={`Type of ${n.hostname}`} value={n.type} onChange={(e) => setEdits((x) => ({ ...x, hosts: { ...x.hosts, [n.id]: { ...x.hosts[n.id], type: e.target.value as LiveType } } }))}>
                            {LIVE_TYPES.map((t) => (<option key={t} value={t}>{TYPE_LABEL[t]}</option>))}
                          </select>
                        </td>
                        <td>
                          <input type="checkbox" aria-label={`${n.hostname} is critical`} checked={n.critical} onChange={(e) => setEdits((x) => ({ ...x, hosts: { ...x.hosts, [n.id]: { ...x.hosts[n.id], critical: e.target.checked } } }))} />
                        </td>
                        <td>
                          {isGw ? <span className="cy-dim">-</span> : (
                            <select aria-label={`Move ${n.hostname} behind`} value="" onChange={(e) => { if (e.target.value) setEdits((x) => moveHost(x, n.id, e.target.value, gateway, hostSet)) }}>
                              <option value="">choose...</option>
                              {[...parents.filter((p) => p.id !== n.id)].map((p) => (<option key={p.id} value={p.id}>{p.hostname}</option>))}
                            </select>
                          )}
                        </td>
                      </tr>
                    )
                  })}
                </tbody>
              </table>
            </div>
            <p className="cy-note">Mark switches and extra routers as <em>Switch</em> or <em>Router</em> so "Move behind" lists them; backbone links between them cost more to cut.</p>
          </div>

          <div className="cy-col">
            <h3 className="cy-h3">Links</h3>
            <div className="cy-addrow">
              <input list="cy-dev" value={a} onChange={(e) => setA(e.target.value)} placeholder="device A (ip or name)" aria-label="Device A" />
              <input list="cy-dev" value={b} onChange={(e) => setB(e.target.value)} placeholder="device B" aria-label="Device B" onKeyDown={(e) => { if (e.key === 'Enter') add() }} />
              <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="label (optional)" aria-label="Link label" maxLength={24} />
              <label className="cy-check"><input type="checkbox" checked={trust} onChange={(e) => setTrust(e.target.checked)} /><span>Trust link</span></label>
              <button type="button" className="cy-btn cy-primary" onClick={add}>Add link</button>
              <datalist id="cy-dev">{nodes.map((n) => (<option key={n.id} value={n.id}>{n.hostname}</option>))}</datalist>
            </div>
            {formErr && <p className="cy-err" role="alert">{formErr}</p>}
            <p className="cy-note">A name that is not in the scan (for example <code>sw-lab-1</code>) becomes a switch node, so you can model devices that never answer a scan.</p>

            <div className="cy-scroll cy-links" role="region" aria-label="Links" tabIndex={0}>
              {links.map((l) => (
                <div key={l.id} className="cy-linkrow">
                  <span>{model.byId[l.source].hostname} <i>⇄</i> {model.byId[l.target].hostname}{l.label ? <em> · {l.label}</em> : null}{model.trustLinks.has(l.id) ? <em className="cy-trusttag"> trust</em> : null}</span>
                  <button type="button" aria-label={`Remove link ${model.byId[l.source].hostname} to ${model.byId[l.target].hostname}`} onClick={() => setEdits((x) => removeLink(x, l.source, l.target, gateway, hostSet))}>×</button>
                </div>
              ))}
              {!links.length && <p className="cy-dim">No links. Hosts are not connected to anything.</p>}
            </div>
            <div className="cy-btns cy-btns-2">
              <button type="button" className="cy-btn" disabled={!nonStar} onClick={() => setEdits((x) => ({ ...x, added: [], removed: [] }))}>Reset to star</button>
              <button type="button" className="cy-btn" onClick={() => downloadBlob(`vanos-links-${netKey}.csv`, exportLinks(model), 'text/csv')}>Export CSV</button>
            </div>

            <details className="cy-import">
              <summary>Import links</summary>
              <p className="cy-note">One link per line: <code>a,b,label,trust</code>, <code>a -&gt; b</code>, or JSON like <code>[&#123;"a":"192.168.100.1","b":"sw1"&#125;]</code>.</p>
              <textarea value={importText} onChange={(e) => setImportText(e.target.value)} rows={5} spellCheck={false} aria-label="Links to import" placeholder={'192.168.100.1,sw-lab-1\nsw-lab-1,192.168.100.14,uplink'} />
              <label className="cy-check"><input type="checkbox" checked={replaceUp} onChange={(e) => setReplaceUp(e.target.checked)} /><span>Hosts placed behind a device lose their direct gateway link</span></label>
              <div className="cy-btns cy-btns-2">
                <button type="button" className="cy-btn cy-primary" disabled={!importText.trim()} onClick={() => doImport(importText)}>Import</button>
                <button type="button" className="cy-btn" onClick={() => fileRef.current?.click()}>From file</button>
              </div>
              <input ref={fileRef} type="file" accept=".csv,.json,.txt" hidden onChange={(e) => void onFile(e.target.files?.[0])} />
              {importMsg && <p className="cy-note" role="status">{importMsg}</p>}
            </details>
            <button type="button" className="cy-linkbtn" onClick={() => { if (window.confirm('Remove all your link edits, device types and critical marks for this network?')) setEdits(() => ({ ...EMPTY_EDITS, gateway: edits.gateway })) }}>Reset all edits for this network</button>
          </div>
        </div>
      </div>
    </GlassPanel>
  )
}

