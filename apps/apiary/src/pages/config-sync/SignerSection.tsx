import { ShieldCheck } from 'lucide-react'
import { shortHex } from '../../lib/format'
import { Dot, Section } from '../../shell/primitives'
import { useManagementSelf } from '../../state/connection'

/**
 * 当前签名者与本机授权，只读。
 *
 * 桥用哪把 admin 私钥认证，治理 op 就必须由同一把公钥签署，所以这里显示的是「GUI 能
 * 签的身份」。`root` 表示这把密钥就是治理根；`local_root` 表示本机节点自己持有根签名
 * 密钥——两者独立，决定「你能不能提交」与「提交能否自动落盘」。
 */
export function SignerSection() {
  const self = useManagementSelf()
  const identity = self.data

  if (self.isError) {
    return (
      <Section title="当前签名者" icon={<ShieldCheck size={16} strokeWidth={1.75} />}>
        <span className="text-[13px] text-[var(--muted-fg)]">
          读不到本机身份：需要 DELEGATE_ADMIN；未连接桥时此处为空。
        </span>
      </Section>
    )
  }
  if (!identity) return null

  const active = identity.grants.filter((grant) => grant.active)
  return (
    <Section
      title="当前签名者"
      icon={<ShieldCheck size={16} strokeWidth={1.75} />}
      meta={
        <span className="flex items-center gap-1.5">
          <Dot tone={identity.root ? 'success' : 'idle'} />
          {identity.root ? '治理根' : '非治理根 · 只能提交自己权限内的动作'}
        </span>
      }
    >
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[13px]">
        <dt className="text-[var(--muted-fg)]">公钥</dt>
        <dd className="font-mono" title={identity.public}>
          {shortHex(identity.public, 10, 8)}
        </dd>
        <dt className="text-[var(--muted-fg)]">主体</dt>
        <dd className="font-mono" title={identity.principal}>
          {shortHex(identity.principal, 10, 8)}
        </dd>
        <dt className="text-[var(--muted-fg)]">本机根密钥</dt>
        <dd>{identity.local_root ? '有' : '无'}</dd>
        <dt className="text-[var(--muted-fg)]">下一个作者序号</dt>
        <dd className="font-mono">{identity.next_author_seq}</dd>
        <dt className="text-[var(--muted-fg)]">自身授权</dt>
        <dd>
          {identity.grants.length === 0
            ? identity.root
              ? '治理根不受能力表限制'
              : '该主体没有任何授权'
            : `${active.length} / ${identity.grants.length} 项当前有效`}
        </dd>
      </dl>
    </Section>
  )
}
