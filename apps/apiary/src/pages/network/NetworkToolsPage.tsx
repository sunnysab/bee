import { invoke } from '@tauri-apps/api/core'
import { open } from '@tauri-apps/plugin-dialog'
import { FolderOpen, Network, UserPlus, RefreshCw, LogIn } from 'lucide-react'
import { useState } from 'react'
import { Button, Input } from '../../shell/controls'
import { PageHeader } from '../../shell/primitives'

type Created = { directory: string; networkId: string; authorityPublic: string; cidrs: string[] }
type Issued = { directory: string; nodeId: string; address: string; revision: number }
type Joined = { nodeId: string; networkId: string; address: string; configPath: string }

async function pick(set: (path: string) => void) {
  const path = await open({ directory: true, multiple: false })
  if (typeof path === 'string') set(path)
}

function Folder({ label, path, set, disabled }: { label: string; path: string; set: (path: string) => void; disabled?: boolean }) {
  return <div className="flex min-w-0 flex-wrap items-center gap-3">
    <Button disabled={disabled} icon={<FolderOpen size={18} />} onClick={() => void pick(set)}>{label}</Button>
    {path && <span className="min-w-0 break-all text-base">{path}</span>}
  </div>
}

export function NetworkToolsPage() {
  const [name, setName] = useState('')
  const [cidr, setCidr] = useState('')
  const [createParent, setCreateParent] = useState('')
  const [network, setNetwork] = useState('')
  const [publicKey, setPublicKey] = useState('')
  const [addParent, setAddParent] = useState('')
  const [refreshParent, setRefreshParent] = useState('')
  const [refreshPublic, setRefreshPublic] = useState('')
  const [memberPackage, setMemberPackage] = useState('')
  const [joinPackage, setJoinPackage] = useState('')
  const [device, setDevice] = useState('')
  const [result, setResult] = useState<string[]>([])
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)

  function chooseNetwork(path: string) {
    setNetwork(path)
    setRefreshPublic('')
    setMemberPackage('')
  }

  async function run(action: () => Promise<string[]>) {
    setBusy(true)
    setError('')
    setResult([])
    try { setResult(await action()) } catch (e) { setError(String(e)) } finally { setBusy(false) }
  }
  const validName = /^[A-Za-z0-9_][A-Za-z0-9._-]{0,63}$/.test(name)
  const validPublic = /^[0-9a-fA-F]{64}$/.test(publicKey)
  return <>
    <PageHeader title="网络管理" />
    <div className="grid gap-4 p-4 lg:grid-cols-2">
      <section className="flex flex-col gap-4 rounded-xl border bg-[var(--panel)] p-5">
        <h2 className="flex items-center gap-2 text-xl font-semibold"><Network size={22} />创建网络</h2>
        <Input aria-label="网络名称" placeholder="网络名称" value={name} onChange={e => setName(e.target.value)} />
        <Input aria-label="网络网段" placeholder="网络网段" value={cidr} onChange={e => setCidr(e.target.value)} />
        <Folder label="选择存放目录" path={createParent} set={setCreateParent} disabled={busy} />
        <Button variant="primary" disabled={busy || !createParent || !validName} onClick={() => void run(async () => {
          const value = await invoke<Created>('apiary_network_create', { name, cidr, path: `${createParent}/${name}` })
          chooseNetwork(value.directory)
          return [`网络目录 ${value.directory}`, `网络 ID ${value.networkId}`, `Authority 公钥 ${value.authorityPublic}`, ...value.cidrs.map(x => `网段 ${x}`)]
        })}>创建网络</Button>
      </section>
      <section className="flex flex-col gap-4 rounded-xl border bg-[var(--panel)] p-5">
        <h2 className="flex items-center gap-2 text-xl font-semibold"><UserPlus size={22} />添加成员</h2>
        <Folder label="选择网络目录" path={network} set={chooseNetwork} disabled={busy} />
        <Input aria-label="成员公钥" placeholder="成员公钥" value={publicKey} onChange={e => setPublicKey(e.target.value)} />
        <Folder label="选择产包目录" path={addParent} set={setAddParent} disabled={busy} />
        <Button variant="primary" disabled={busy || !network || !addParent || !validPublic} onClick={() => void run(async () => {
          const value = await invoke<Issued>('apiary_network_member_add', { network, public: publicKey, out: `${addParent}/member-${publicKey.toLowerCase()}` })
          return [`成员地址 ${value.address}`, `节点 ID ${value.nodeId}`, `成员包 ${value.directory}`]
        })}>添加成员</Button>
      </section>
      <section className="flex flex-col gap-4 rounded-xl border bg-[var(--panel)] p-5">
        <h2 className="flex items-center gap-2 text-xl font-semibold"><RefreshCw size={22} />刷新成员包</h2>
        <Folder label="选择网络目录" path={network} set={chooseNetwork} disabled={busy} />
        <Folder label="选择成员包" path={memberPackage} disabled={busy || !network} set={path => {
          setMemberPackage(path)
          setRefreshPublic('')
          void run(async () => {
            const value = await invoke<string>('apiary_package_member', { network, package: path })
            setRefreshPublic(value)
            return [`成员公钥 ${value}`]
          })
        }} />
        <Folder label="选择产包目录" path={refreshParent} set={setRefreshParent} disabled={busy} />
        <Button variant="primary" disabled={busy || !network || !refreshPublic || !refreshParent} onClick={() => void run(async () => {
          const value = await invoke<Issued>('apiary_network_member_refresh', { network, public: refreshPublic, out: `${refreshParent}/member-${refreshPublic}-refresh` })
          return [`新版本 ${value.revision}`, `成员地址 ${value.address}`, `成员包 ${value.directory}`]
        })}>刷新成员包</Button>
      </section>
      <section className="flex flex-col gap-4 rounded-xl border bg-[var(--panel)] p-5">
        <h2 className="flex items-center gap-2 text-xl font-semibold"><LogIn size={22} />加入网络</h2>
        <Folder label="选择成员包" path={joinPackage} set={setJoinPackage} disabled={busy} />
        <Folder label="选择设备目录" path={device} set={setDevice} disabled={busy} />
        <Button variant="primary" disabled={busy || !joinPackage || !device} onClick={() => void run(async () => {
          const value = await invoke<Joined>('apiary_member_join', { package: joinPackage, directory: device })
          return [`成员地址 ${value.address}`, `节点 ID ${value.nodeId}`, `配置 ${value.configPath}`]
        })}>加入网络</Button>
      </section>
      {(error || result.length > 0) && <section role="status" className="flex flex-col gap-2 break-all rounded-xl border bg-[var(--panel)] p-5 text-base lg:col-span-2">
        {error ? <strong className="text-[var(--warning-text)]">{error}</strong> : result.map(line => <div key={line}>{line}</div>)}
      </section>}
    </div>
  </>
}
