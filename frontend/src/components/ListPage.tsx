import { keepPreviousData, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { type ReactNode, useEffect, useId, useState } from "react";
import { useSearchParams } from "react-router";
import { del, download, get, type Page, post } from "../lib/api";
import { label } from "../lib/format";
import { useWorkspace } from "../lib/session";
import { Dialog, ErrorNotice, Loading, Notice, PageHeader } from "./ui";

export type Column<T> = { key: string; title: string; render: (row: T) => ReactNode; sort?: string; numeric?: boolean };
export type Filter = { name: string; title: string; options: string[] };

export function DataTable<T extends { id: string }>({
  caption,
  columns,
  rows,
  sort,
  onSort,
  selected,
  onSelect,
}: {
  caption: string;
  columns: Column<T>[];
  rows: T[];
  sort?: string;
  onSort?: (value: string) => void;
  selected?: Set<string>;
  onSelect?: (ids: string[], on: boolean) => void;
}) {
  return (
    // Focusable so keyboard users can scroll a wide table sideways.
    <div className="table-wrap" tabIndex={0} role="region" aria-label={`${caption}, table`}>
      <table className="data-table">
        <caption className="visually-hidden">{caption}</caption>
        <thead>
          <tr>
            {onSelect && (
              <th scope="col">
                <input type="checkbox" aria-label="Select every row on this page" checked={rows.every((r) => selected?.has(r.id))} onChange={(e) => onSelect(rows.map((r) => r.id), e.target.checked)} />
              </th>
            )}
            {columns.map((column) => {
              const current = column.sort && sort?.replace(/^-/, "") === column.sort;
              const descending = sort?.startsWith("-");
              return (
                <th
                  key={column.key}
                  scope="col"
                  className={column.numeric ? "num" : undefined}
                  aria-sort={current ? (descending ? "descending" : "ascending") : undefined}
                >
                  {column.sort && onSort ? (
                    <button
                      type="button"
                      className="sort"
                      data-active={Boolean(current)}
                      onClick={() => onSort(current && !descending ? `-${column.sort}` : column.sort!)}
                    >
                      {column.title}
                      <span aria-hidden="true">{current ? (descending ? "↓" : "↑") : ""}</span>
                    </button>
                  ) : (
                    column.title
                  )}
                </th>
              );
            })}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={row.id}>
              {onSelect && (
                <td data-label="Select">
                  <input type="checkbox" aria-label="Select this row" checked={selected?.has(row.id) ?? false} onChange={(e) => onSelect([row.id], e.target.checked)} />
                </td>
              )}
              {columns.map((column) => (
                <td key={column.key} data-label={column.title} className={column.numeric ? "num" : undefined}>
                  <div>{column.render(row)}</div>
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const RESERVED = new Set(["page", "sort", "evidence"]);

export function ListPage<T extends { id: string }>({
  title,
  intro,
  resource,
  columns,
  filters,
  searchLabel,
  defaultSort,
  empty,
  actions,
  exportable,
  refetchInterval,
  notice,
  selection,
  fixedParams,
}: {
  title: string;
  intro: ReactNode;
  resource: string;
  columns: Column<T>[];
  filters: Filter[];
  searchLabel?: string;
  defaultSort: string;
  empty: ReactNode;
  actions?: ReactNode;
  exportable?: boolean;
  refetchInterval?: (rows: T[]) => number | false;
  notice?: ReactNode;
  selection?: { label: string; onAction: (ids: string[]) => void };
  fixedParams?: Record<string, string>;
}) {
  const { base, can } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const searchId = useId();
  const [hidden, setHidden] = useState<string[]>([]);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [draft, setDraft] = useState(params.get("q") ?? "");
  const q = params.get("q") ?? "";

  // The URL is the source of truth, so back, refresh and shared links keep the same view.
  const update = (changes: Record<string, string>) =>
    setParams((previous) => {
      const next = new URLSearchParams(previous);
      for (const [key, value] of Object.entries(changes)) value ? next.set(key, value) : next.delete(key);
      if (!("page" in changes)) next.delete("page");
      return next;
    });

  useEffect(() => setDraft(q), [q]);
  useEffect(() => {
    if (draft === q) return;
    const timer = setTimeout(() => update({ q: draft }), 300);
    return () => clearTimeout(timer);
  }, [draft]);

  const sort = params.get("sort") ?? defaultSort;
  const page = Math.max(1, Number.parseInt(params.get("page") ?? "1", 10) || 1);
  const active = [...params].filter(([name, value]) => !RESERVED.has(name) && value);
  const query = new URLSearchParams(active);
  if (fixedParams) {
    for (const [key, value] of Object.entries(fixedParams)) {
      if (!query.has(key)) query.set(key, value);
    }
  }
  query.set("sort", sort);
  const list = useQuery({
    queryKey: [base, resource, query.toString(), page],
    queryFn: ({ signal }) => get<Page<T>>(`${base}/${resource}?${query}&page=${page}&page_size=50`, signal),
    placeholderData: (previous, previousQuery) =>
      previousQuery?.queryKey[0] === base ? keepPreviousData(previous) : undefined,
    refetchInterval: ({ state }) => (state.data && refetchInterval ? refetchInterval(state.data.items) : false),
  });
  const csv = useMutation({ mutationFn: () => download(`${base}/${resource}.csv?${query}`) });
  // A selection never outlives the list it was made in, so a bulk change cannot touch rows that are out of sight.
  const listKey = `${query}&${page}`;
  useEffect(() => setSelected(new Set()), [listKey]);
  const visible = columns.filter((c) => !hidden.includes(c.key));
  const names = Object.fromEntries(filters.map((f) => [f.name, f.title]));
  const data = list.data;
  const pages = data ? Math.max(1, Math.ceil(data.total / data.page_size)) : 1;

  return (
    <div className="page">
      <PageHeader
        title={title}
        actions={
          <>
            {exportable && can("data.export") && (
              <button type="button" className="btn" disabled={csv.isPending || !data?.total} onClick={() => csv.mutate()}>
                {csv.isPending ? "Exporting…" : "Export CSV"}
              </button>
            )}
            {actions}
            <ViewMenu resource={resource} query={query.toString()} columns={columns} hidden={hidden} setHidden={setHidden} apply={(text) => setParams(new URLSearchParams(text))} />
          </>
        }
      >
        {intro}
      </PageHeader>
      {notice}
      {csv.error && <ErrorNotice error={csv.error} />}
      <div className="stack-s">
        <div className="filters" role="group" aria-label="Filters">
          {searchLabel && (
            <div className="field wide">
              <label htmlFor={searchId}>{searchLabel}</label>
              <input id={searchId} type="search" maxLength={200} value={draft} onChange={(e) => setDraft(e.target.value)} />
            </div>
          )}
          {/* Phones show records instead of columns, so the sortable headers are replaced by this. */}
          <div className="field phone-sort">
            <label htmlFor={`${searchId}-sort`}>Sort by</label>
            <select id={`${searchId}-sort`} value={sort} onChange={(e) => update({ sort: e.target.value })}>
              {columns.flatMap((c) =>
                c.sort
                  ? [
                      <option key={c.sort} value={c.sort}>{`${c.title}, ascending`}</option>,
                      <option key={`-${c.sort}`} value={`-${c.sort}`}>{`${c.title}, descending`}</option>,
                    ]
                  : [],
              )}
            </select>
          </div>
          {filters.map((filter) => (
            <FilterSelect key={filter.name} filter={filter} value={params.get(filter.name) ?? ""} onChange={(v) => update({ [filter.name]: v })} />
          ))}
        </div>
        {active.length > 0 && (
          <div className="active-filters">
            <span className="muted">Active filters</span>
            {active.map(([name, value]) => (
              <span className="chip" key={name}>
                {name === "q" ? "Search" : (names[name] ?? label(name))}: {name === "q" || name.endsWith("_id") ? value : label(value)}
                <button type="button" aria-label={`Remove filter ${names[name] ?? label(name)}`} onClick={() => update({ [name]: "" })}>
                  ✕
                </button>
              </span>
            ))}
            <button
              type="button"
              className="btn btn-quiet"
              onClick={() => update(Object.fromEntries(active.map(([name]) => [name, ""])))}
            >
              Clear all
            </button>
          </div>
        )}
      </div>
      <div className="panel">
        {list.error && !data ? (
          <div style={{ padding: 16 }}>
            <ErrorNotice error={list.error} retry={() => void list.refetch()} />
          </div>
        ) : !data ? (
          <Loading what={title.toLowerCase()} rows={10} />
        ) : (
          <>
            {list.error && (
              <Notice tone="warning" role="status">
                Showing the last loaded data. Refresh failed: {list.error.message}
              </Notice>
            )}
            {data.items.length > 0 ? (
              <>
                {selection && selected.size > 0 && (
                  <div className="selection" role="status">
                    {selected.size} selected
                    <button type="button" className="btn" onClick={() => selection.onAction([...selected])}>{selection.label}</button>
                    <button type="button" className="btn btn-quiet" onClick={() => setSelected(new Set())}>Clear selection</button>
                  </div>
                )}
                <DataTable
                  caption={title}
                  columns={visible}
                  rows={data.items}
                  sort={sort}
                  onSort={(value) => update({ sort: value })}
                  selected={selected}
                  onSelect={selection && ((ids, on) => setSelected((old) => { const next = new Set(old); for (const id of ids) on ? next.add(id) : next.delete(id); return next; }))}
                />
              </>
            ) : (
              <div className="empty">{data.total > 0 ? "This page is past the end of the results." : active.length ? "No records match the active filters." : empty}</div>
            )}
            <div className="pager">
              <span role="status">
                {data.total === 0
                  ? "0 records"
                  : data.items.length
                    ? `${(page - 1) * data.page_size + 1}–${(page - 1) * data.page_size + data.items.length} of ${data.total}`
                    : `${data.total} records`}
                {list.isFetching && list.isPlaceholderData ? " · updating" : ""}
              </span>
              {(pages > 1 || page > 1) && (
                <span className="row">
                  <button type="button" className="btn" disabled={page <= 1} onClick={() => update({ page: String(Math.min(page - 1, pages)) })}>
                    Previous
                  </button>
                  Page {page} of {pages}
                  <button type="button" className="btn" disabled={page >= pages} onClick={() => update({ page: String(page + 1) })}>
                    Next
                  </button>
                </span>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  );
}

type View = { id: string; name: string; query: string; hidden_columns: string[] };

function ViewMenu<T>({ resource, query, columns, hidden, setHidden, apply }: { resource: string; query: string; columns: Column<T>[]; hidden: string[]; setHidden: (keys: string[]) => void; apply: (query: string) => void }) {
  const { base } = useWorkspace();
  const client = useQueryClient();
  const [open, setOpen] = useState(false);
  const [name, setName] = useState("");
  const id = useId();
  const key = [base, "views", resource];
  const views = useQuery({ queryKey: key, queryFn: () => get<View[]>(`${base}/views?resource=${resource}`), enabled: open });
  const save = useMutation({
    mutationFn: () => post(`${base}/views`, { resource, name, query, hidden_columns: hidden }),
    onSuccess: () => { setName(""); return client.invalidateQueries({ queryKey: key }); },
  });
  const remove = useMutation({ mutationFn: (view: string) => del(`${base}/views/${view}`), onSuccess: () => client.invalidateQueries({ queryKey: key }) });
  return (
    <>
      <button type="button" className="btn" onClick={() => setOpen(true)}>Views and columns</button>
      {open && (
        <Dialog title="Views and columns" onClose={() => setOpen(false)}>
          <form onSubmit={(event) => { event.preventDefault(); if (!save.isPending) save.mutate(); }}>
            <div className="body stack">
              <fieldset className="checks"><legend>Columns</legend>
                {columns.map((c, index) => (
                  <label key={c.key}>
                    <input type="checkbox" disabled={index === 0} checked={!hidden.includes(c.key)} onChange={() => setHidden(hidden.includes(c.key) ? hidden.filter((k) => k !== c.key) : [...hidden, c.key])} /> {c.title}
                  </label>
                ))}
              </fieldset>
              <div className="stack-s"><h3>Saved views</h3>
                {views.error ? <ErrorNotice error={views.error} /> : !views.data ? <p role="status">Loading…</p> : views.data.length ? (
                  <ul className="stack-s">{views.data.map((view) => (
                    <li key={view.id} className="row">
                      <button type="button" className="btn" onClick={() => { setHidden(view.hidden_columns); apply(view.query); setOpen(false); }}>{view.name}</button>
                      <button type="button" className="btn btn-quiet" aria-label={`Delete view ${view.name}`} onClick={() => remove.mutate(view.id)}>Delete</button>
                    </li>
                  ))}</ul>
                ) : <p className="muted">None yet. Views are private to you.</p>}
              </div>
              <div className="field"><label htmlFor={id}>Save the current filters, sort and columns as</label><input id={id} required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} /></div>
              {save.error && <ErrorNotice error={save.error} />}
            </div>
            <footer><button type="submit" className="btn btn-primary" disabled={save.isPending}>Save view</button></footer>
          </form>
        </Dialog>
      )}
    </>
  );
}

function FilterSelect({ filter, value, onChange }: { filter: Filter; value: string; onChange: (value: string) => void }) {
  const id = useId();
  return (
    <div className="field">
      <label htmlFor={id}>{filter.title}</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)}>
        <option value="">All</option>
        {filter.options.map((option) => (
          <option key={option} value={option}>
            {label(option)}
          </option>
        ))}
      </select>
    </div>
  );
}
