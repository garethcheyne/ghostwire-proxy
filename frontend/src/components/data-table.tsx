'use client'

import {
  type CellData,
  type ColumnDef,
  type ColumnFiltersState,
  type ColumnVisibilityState,
  type RowData,
  type RowSelectionState,
  type SortingState,
  type TableFeatures,
  columnFilteringFeature,
  columnVisibilityFeature,
  createFilteredRowModel,
  createPaginatedRowModel,
  createSortedRowModel,
  filterFn_equals,
  filterFn_includesString,
  flexRender,
  rowPaginationFeature,
  rowSelectionFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_alphanumericCaseSensitive,
  sortFn_basic,
  sortFn_datetime,
  sortFn_text,
  sortFn_textCaseSensitive,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { Button } from '@/components/ui/button'
import { cn } from '@/lib/utils'
import { ChevronLeft, ChevronRight, ChevronsLeft, ChevronsRight } from 'lucide-react'
import { Fragment, useState, ReactNode } from 'react'
import { useIsMobile } from '@/hooks/use-mobile'

declare module '@tanstack/react-table' {
  // Lets a column add classes to its header and cells, e.g. `meta: { className: 'hidden md:table-cell' }`
  // to drop a low-value column from the desktop-width table.
  // On phones each row is a card instead (see MobileRows): `mobile` places the column in it, and
  // `label` names it there when the header is a sort button rather than text.
  interface ColumnMeta<in out TFeatures extends TableFeatures, in out TData extends RowData, TValue extends CellData = CellData> {
    className?: string
    /** Phone card: 'title' heads the card, 'actions' is its footer, 'hidden' leaves it out. */
    mobile?: 'title' | 'actions' | 'hidden'
    /** The column's name in the phone card when its header isn't plain text. */
    label?: string
  }
}

/**
 * The table features every DataTable uses (TanStack Table v9 registers features explicitly).
 * Column definitions are typed against it: `ColumnDef<DataTableFeatures, Row>`.
 */
export const dataTableFeatures = tableFeatures({
  columnFilteringFeature,
  columnVisibilityFeature,
  rowPaginationFeature,
  rowSelectionFeature,
  rowSortingFeature,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
  paginatedRowModel: createPaginatedRowModel(),
  filterFns: { includesString: filterFn_includesString, equals: filterFn_equals },
  sortFns: {
    alphanumeric: sortFn_alphanumeric,
    alphanumericCaseSensitive: sortFn_alphanumericCaseSensitive,
    basic: sortFn_basic,
    datetime: sortFn_datetime,
    text: sortFn_text,
    textCaseSensitive: sortFn_textCaseSensitive,
  },
})

export type DataTableFeatures = typeof dataTableFeatures

interface DataTableProps<TData extends RowData> {
  columns: ColumnDef<DataTableFeatures, TData>[]
  data: TData[]
  toolbar?: ReactNode
  pageSize?: number
  emptyMessage?: string
  emptyIcon?: ReactNode
  /** Render expanded content below a row */
  renderSubRow?: (row: TData) => ReactNode
  /** Which row IDs are expanded (controlled) */
  expandedRowId?: string | null
  /** Custom accessor to get the row's expansion ID (defaults to row.id) */
  getRowExpansionId?: (row: TData) => string
  /** Enable row selection with checkboxes */
  enableRowSelection?: boolean
  /** Controlled row selection state */
  rowSelection?: RowSelectionState
  /** Callback when row selection changes */
  onRowSelectionChange?: (selection: RowSelectionState) => void
  /** Custom row ID accessor for selection (defaults to row index) */
  getRowId?: (row: TData) => string
}

export function DataTable<TData extends RowData>({
  columns,
  data,
  toolbar,
  pageSize = 20,
  emptyMessage = 'No results.',
  emptyIcon,
  renderSubRow,
  expandedRowId,
  getRowExpansionId,
  enableRowSelection,
  rowSelection: controlledRowSelection,
  onRowSelectionChange,
  getRowId,
}: DataTableProps<TData>) {
  const [sorting, setSorting] = useState<SortingState>([])
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([])
  const [columnVisibility, setColumnVisibility] = useState<ColumnVisibilityState>({})
  const [internalRowSelection, setInternalRowSelection] = useState<RowSelectionState>({})

  const rowSelection = controlledRowSelection ?? internalRowSelection
  const handleRowSelectionChange = (updaterOrValue: RowSelectionState | ((old: RowSelectionState) => RowSelectionState)) => {
    const newValue = typeof updaterOrValue === 'function' ? updaterOrValue(rowSelection) : updaterOrValue
    if (onRowSelectionChange) onRowSelectionChange(newValue)
    else setInternalRowSelection(newValue)
  }

  const isMobile = useIsMobile()

  const table = useTable({
    features: dataTableFeatures,
    data,
    columns,
    onSortingChange: setSorting,
    onColumnFiltersChange: setColumnFilters,
    onColumnVisibilityChange: setColumnVisibility,
    enableRowSelection: enableRowSelection ?? false,
    onRowSelectionChange: handleRowSelectionChange,
    state: { sorting, columnFilters, columnVisibility, rowSelection },
    initialState: { pagination: { pageIndex: 0, pageSize } },
    getRowId: getRowId ? (row: TData) => getRowId(row) : undefined,
  })

  return (
    <div className="space-y-3">
      {toolbar}

      {isMobile ? (
        <MobileRows
          table={table}
          emptyMessage={emptyMessage}
          emptyIcon={emptyIcon}
          renderSubRow={renderSubRow}
          expandedRowId={expandedRowId}
          getRowExpansionId={getRowExpansionId}
        />
      ) : (
      <div className="rounded-xl border border-border bg-card overflow-hidden">
        <Table>
          <TableHeader>
            {table.getHeaderGroups().map((headerGroup) => (
              <TableRow key={headerGroup.id} className="hover:bg-transparent border-border">
                {headerGroup.headers.map((header) => (
                  <TableHead
                    key={header.id}
                    className={cn('text-xs font-medium text-muted-foreground h-10', header.column.columnDef.meta?.className)}
                  >
                    {header.isPlaceholder
                      ? null
                      : flexRender(header.column.columnDef.header, header.getContext())}
                  </TableHead>
                ))}
              </TableRow>
            ))}
          </TableHeader>
          <TableBody>
            {table.getRowModel().rows?.length ? (
              table.getRowModel().rows.map((row) => {
                const rowId = getRowExpansionId
                  ? getRowExpansionId(row.original)
                  : (row.original as TData & { id?: string }).id
                const isExpanded = expandedRowId != null && rowId === expandedRowId
                return (
                  <Fragment key={row.id}>
                    <TableRow
                      data-state={row.getIsSelected() && 'selected'}
                      className="border-border"
                    >
                      {row.getVisibleCells().map((cell) => (
                        <TableCell key={cell.id} className={cn('py-2.5 text-sm', cell.column.columnDef.meta?.className)}>
                          {flexRender(cell.column.columnDef.cell, cell.getContext())}
                        </TableCell>
                      ))}
                    </TableRow>
                    {isExpanded && renderSubRow && (
                      <TableRow key={`${row.id}-sub`} className="hover:bg-transparent border-border">
                        <TableCell colSpan={row.getVisibleCells().length} className="p-0">
                          {renderSubRow(row.original)}
                        </TableCell>
                      </TableRow>
                    )}
                  </Fragment>
                )
              })
            ) : (
              <TableRow>
                <TableCell colSpan={columns.length} className="h-32 text-center">
                  <div className="flex flex-col items-center justify-center gap-2 text-muted-foreground">
                    {emptyIcon}
                    <p className="text-sm">{emptyMessage}</p>
                  </div>
                </TableCell>
              </TableRow>
            )}
          </TableBody>
        </Table>
      </div>
      )}

      {/* Pagination */}
      {table.getPageCount() > 1 && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-1">
          <p className="text-xs text-muted-foreground">
            {enableRowSelection && Object.keys(rowSelection).length > 0 && (
              <span className="font-medium text-foreground">{Object.keys(rowSelection).length} selected &middot; </span>
            )}
            {table.getFilteredRowModel().rows.length} total &middot; Page{' '}
            {table.state.pagination.pageIndex + 1} of {table.getPageCount()}
          </p>
          <div className="flex items-center gap-1">
            <Button
              variant="outline"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.setPageIndex(0)}
              disabled={!table.getCanPreviousPage()}
            >
              <ChevronsLeft className="h-4 w-4" />
            </Button>
            <Button
              variant="outline"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.previousPage()}
              disabled={!table.getCanPreviousPage()}
            >
              <ChevronLeft className="h-4 w-4" />
            </Button>
            <Button
              variant="outline"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.nextPage()}
              disabled={!table.getCanNextPage()}
            >
              <ChevronRight className="h-4 w-4" />
            </Button>
            <Button
              variant="outline"
              size="icon"
              className="h-8 w-8"
              onClick={() => table.setPageIndex(table.getPageCount() - 1)}
              disabled={!table.getCanNextPage()}
            >
              <ChevronsRight className="h-4 w-4" />
            </Button>
          </div>
        </div>
      )}
    </div>
  )
}

type DataTableInstance<TData extends RowData> = ReturnType<typeof useTable<DataTableFeatures, TData>>

function columnLabel(column: { id: string; columnDef: { header?: unknown; meta?: { label?: string } } }) {
  if (column.columnDef.meta?.label) return column.columnDef.meta.label
  if (typeof column.columnDef.header === 'string' && column.columnDef.header) return column.columnDef.header
  const words = column.id.replace(/_/g, ' ')
  return words.charAt(0).toUpperCase() + words.slice(1)
}

/**
 * The phone layout: each row is a card (the title column on top, the other columns as
 * label and value, the actions underneath), so nothing scrolls sideways. Sort buttons and the
 * select-all box, which live in the column headers on a wide screen, sit in a bar above.
 */
function MobileRows<TData extends RowData>({
  table,
  emptyMessage,
  emptyIcon,
  renderSubRow,
  expandedRowId,
  getRowExpansionId,
}: {
  table: DataTableInstance<TData>
  emptyMessage: string
  emptyIcon?: ReactNode
  renderSubRow?: (row: TData) => ReactNode
  expandedRowId?: string | null
  getRowExpansionId?: (row: TData) => string
}) {
  const headers = table.getHeaderGroups()[0]?.headers ?? []
  // Headers that are controls (sort buttons, select all), not just a name.
  const controls = headers.filter(
    (h) => !h.isPlaceholder && typeof h.column.columnDef.header === 'function' && h.column.columnDef.meta?.mobile !== 'hidden' && h.column.id !== 'actions'
  )
  const rows = table.getRowModel().rows

  return (
    <div className="space-y-2">
      {controls.length > 0 && rows.length > 0 && (
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 rounded-xl border border-border bg-card px-3 py-1">
          {controls.map((h) => (
            <div key={h.id} className="flex items-center text-xs text-muted-foreground [&_button]:ml-0">
              {flexRender(h.column.columnDef.header, h.getContext())}
            </div>
          ))}
        </div>
      )}
      {rows.length ? (
        rows.map((row) => {
          const cells = row.getVisibleCells().filter((c) => c.column.columnDef.meta?.mobile !== 'hidden')
          const select = cells.find((c) => c.column.id === 'select')
          const actions = cells.find((c) => c.column.id === 'actions' || c.column.columnDef.meta?.mobile === 'actions')
          const rest = cells.filter((c) => c !== select && c !== actions)
          const title = rest.find((c) => c.column.columnDef.meta?.mobile === 'title') ?? rest[0]
          const fields = rest.filter((c) => c !== title)
          const original = row.original as TData & { id?: string }
          const rowId = getRowExpansionId ? getRowExpansionId(original) : original.id
          const isExpanded = expandedRowId != null && rowId === expandedRowId
          return (
            <div
              key={row.id}
              data-state={row.getIsSelected() ? 'selected' : undefined}
              className="min-w-0 overflow-hidden rounded-xl border border-border bg-card data-[state=selected]:bg-muted"
            >
              <div className="space-y-2 p-3">
                {(select || title) && (
                  <div className="flex min-w-0 items-start gap-2 text-sm">
                    {select && <div className="shrink-0 pt-0.5">{flexRender(select.column.columnDef.cell, select.getContext())}</div>}
                    {title && <div className="min-w-0 flex-1 break-words">{flexRender(title.column.columnDef.cell, title.getContext())}</div>}
                  </div>
                )}
                {fields.length > 0 && (
                  <dl className="grid grid-cols-[minmax(0,auto)_minmax(0,1fr)] items-center gap-x-3 gap-y-1.5 text-sm">
                    {fields.map((c) => (
                      <Fragment key={c.id}>
                        <dt className="text-xs text-muted-foreground">{columnLabel(c.column)}</dt>
                        <dd className="min-w-0 break-words">{flexRender(c.column.columnDef.cell, c.getContext())}</dd>
                      </Fragment>
                    ))}
                  </dl>
                )}
                {actions && (
                  <div className="flex flex-wrap items-center justify-end gap-1 border-t border-border pt-2 [&>div]:flex-wrap [&>div]:justify-end">
                    {flexRender(actions.column.columnDef.cell, actions.getContext())}
                  </div>
                )}
              </div>
              {isExpanded && renderSubRow && <div className="min-w-0">{renderSubRow(row.original as TData)}</div>}
            </div>
          )
        })
      ) : (
        <div className="flex h-32 flex-col items-center justify-center gap-2 rounded-xl border border-border bg-card text-muted-foreground">
          {emptyIcon}
          <p className="text-sm">{emptyMessage}</p>
        </div>
      )}
    </div>
  )
}
