import { FlexRender, tableFeatures, useTable } from '@tanstack/react-table'
import type { CellData, ColumnDef, RowData } from '@tanstack/react-table'
import type { ReactNode } from 'react'
import { useMediaQuery } from '../lib/hooks'

export interface ApiColumnMeta {
  width?: string
  align?: 'left' | 'right'
}

/** 列宽与对齐放在 meta 里，渲染时可以精确复刻设计稿的列宽。 */
const features = tableFeatures({ columnMeta: {} as ApiColumnMeta })

export type ApiColumn<T extends RowData> = ColumnDef<typeof features, T, CellData>

interface DataTableProps<T extends RowData> {
  columns: ReadonlyArray<ApiColumn<T>>
  data: ReadonlyArray<T>
  /** 没有行时显示的文案（未连接 / 暂无数据）。 */
  empty: ReactNode
  /** 行高：桌面 40，触屏 48。 */
  dense?: boolean
}

/**
 * TanStack Table v9 的行/列模型。
 *
 * 桌面渲染语义 `<table>`：列宽由 meta 精确复刻设计稿。
 * 窄屏同一份列定义改渲染成卡片列表——表格在 390 宽里只能横滚，卡片每个字段
 * 都能读全，长 NodeId 也按字断行，不产生横向滚动。
 */
export function DataTable<T extends RowData>({
  columns,
  data,
  empty,
  dense = true,
}: DataTableProps<T>) {
  const compact = useMediaQuery('(max-width: 767px)')
  const table = useTable({
    features,
    columns: columns as ApiColumn<T>[],
    data: data as T[],
  })
  const headers = table.getHeaderGroups()[0]?.headers ?? []
  const rows = table.getRowModel().rows

  if (compact) {
    if (rows.length === 0) {
      return <p className="py-6 text-center text-[15px] text-[var(--muted-fg)]">{empty}</p>
    }
    return (
      <ul className="card-list">
        {rows.map((row) => {
          const cells = row.getAllCells()
          const unlabeled = cells.filter((cell) => !cell.column.columnDef.header)
          const labeled = cells.filter(
            (cell) => cell.column.columnDef.header && cell.column.id !== 'actions',
          )
          const actions = cells.find((cell) => cell.column.id === 'actions')
          return (
            <li key={row.id}>
              {/* 无表头的列（状态点等）单独占卡片首行，不压在字段网格上。 */}
              {unlabeled.length > 0 ? (
                <div className="flex items-center gap-2">
                  {unlabeled.map((cell) => (
                    <FlexRender key={cell.id} cell={cell} />
                  ))}
                </div>
              ) : null}
              <dl>
                {labeled.map((cell) => (
                  <div key={cell.id} className="flex min-w-0 flex-col gap-0.5">
                    <dt className="text-[12.5px] text-[var(--muted-fg)]">
                      {typeof cell.column.columnDef.header === 'string'
                        ? cell.column.columnDef.header
                        : null}
                    </dt>
                    <dd className="min-w-0 text-[15px] text-[var(--fg)]">
                      <FlexRender cell={cell} />
                    </dd>
                  </div>
                ))}
              </dl>
              {actions ? (
                <div className="flex items-center justify-end border-t border-[var(--border)] pt-1">
                  <FlexRender cell={actions} />
                </div>
              ) : null}
            </li>
          )
        })}
      </ul>
    )
  }

  return (
    <div className="w-full overflow-x-auto">
      <table className="table-apiary w-full border-separate border-spacing-0">
        <colgroup>
          {headers.map((header) => (
            <col
              key={header.id}
              style={{ width: header.column.columnDef.meta?.width ?? 'auto' }}
            />
          ))}
        </colgroup>
        <thead>
          <tr>
            {headers.map((header) => (
              <th
                key={header.id}
                scope="col"
                style={{ textAlign: header.column.columnDef.meta?.align ?? 'left' }}
              >
                {header.isPlaceholder ? null : <FlexRender header={header} />}
              </th>
            ))}
          </tr>
        </thead>
        <tbody className={dense ? '' : '[&_td]:h-11 [&_td]:'}>
          {rows.length === 0 ? (
            <tr className="hover:bg-transparent">
              <td
                colSpan={Math.max(headers.length, 1)}
                className="h-14 text-center text-[15px] text-[var(--muted-fg)] hover:bg-transparent"
              >
                {empty}
              </td>
            </tr>
          ) : (
            rows.map((row) => (
              <tr key={row.id}>
                {row.getAllCells().map((cell) => (
                  <td
                    key={cell.id}
                    style={{ textAlign: cell.column.columnDef.meta?.align ?? 'left' }}
                  >
                    <FlexRender cell={cell} />
                  </td>
                ))}
              </tr>
            ))
          )}
        </tbody>
      </table>
    </div>
  )
}
