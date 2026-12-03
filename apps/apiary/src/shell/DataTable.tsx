import { FlexRender, tableFeatures, useTable } from '@tanstack/react-table'
import type { CellData, ColumnDef, RowData } from '@tanstack/react-table'
import type { ReactNode } from 'react'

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
  /** 行高：桌面 32，触屏 44。 */
  dense?: boolean
}

/**
 * TanStack Table v9 的行/列模型 + 手写语义表格标记。
 * 这里不注册排序/过滤特性：数据顺序由后端或页面自身的排序决定。
 */
export function DataTable<T extends RowData>({
  columns,
  data,
  empty,
  dense = true,
}: DataTableProps<T>) {
  const table = useTable({
    features,
    columns: columns as ApiColumn<T>[],
    data: data as T[],
  })
  const headers = table.getHeaderGroups()[0]?.headers ?? []
  const rows = table.getRowModel().rows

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
        <tbody className={dense ? '' : '[&_td]:h-11 [&_td]:text-[13px]'}>
          {rows.length === 0 ? (
            <tr className="hover:bg-transparent">
              <td
                colSpan={Math.max(headers.length, 1)}
                className="h-10 text-center text-[12px] text-[var(--muted-fg)] hover:bg-transparent"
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
