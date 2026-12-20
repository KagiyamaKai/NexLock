import * as React from "react";
import {
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  Download,
  FileJson,
  FileSpreadsheet,
  Filter,
  History,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import { toast } from "sonner";
import { api, errorMessage } from "@/lib/api";
import type { EventCounts, EventFilter, EventPage, SecurityEvent } from "@/lib/types";
import { EVENT_TYPE_OPTIONS, cn, eventLabel, formatDateTime } from "@/lib/utils";
import { SeverityIcon } from "./Dashboard";
import {
  Alert,
  Badge,
  Button,
  Card,
  EmptyState,
  Input,
  PageHeader,
  PageSpinner,
  Select,
  StatusTile,
} from "@/components/ui";

const PAGE_SIZE = 50;

function downloadText(filename: string, content: string, mime: string) {
  const blob = new Blob([content], { type: `${mime};charset=utf-8` });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1500);
}

export function ActivityLogs() {
  const [counts, setCounts] = React.useState<EventCounts | null>(null);
  const [page, setPage] = React.useState<EventPage | null>(null);
  const [offset, setOffset] = React.useState(0);
  const [loadError, setLoadError] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [exporting, setExporting] = React.useState<string | null>(null);
  const [expanded, setExpanded] = React.useState<number | null>(null);

  const [search, setSearch] = React.useState("");
  const [debouncedSearch, setDebouncedSearch] = React.useState("");
  const [eventType, setEventType] = React.useState("all");
  const [severity, setSeverity] = React.useState("all");
  const [fromDate, setFromDate] = React.useState("");
  const [toDate, setToDate] = React.useState("");

  React.useEffect(() => {
    const t = setTimeout(() => {
      setDebouncedSearch(search.trim());
      setOffset(0);
    }, 250);
    return () => clearTimeout(t);
  }, [search]);

  const buildFilter = React.useCallback(
    (withPaging: boolean): EventFilter => ({
      search: debouncedSearch || null,
      eventTypes: eventType !== "all" ? [eventType] : null,
      severity: severity !== "all" ? severity : null,
      from: fromDate ? new Date(`${fromDate}T00:00:00`).toISOString() : null,
      to: toDate ? new Date(`${toDate}T23:59:59.999`).toISOString() : null,
      limit: withPaging ? PAGE_SIZE : null,
      offset: withPaging ? offset : null,
    }),
    [debouncedSearch, eventType, severity, fromDate, toDate, offset],
  );

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const [p, c] = await Promise.all([api.listEvents(buildFilter(true)), api.eventCounts()]);
      setPage(p);
      setCounts(c);
      setLoadError(null);
    } catch (e) {
      setLoadError(errorMessage(e));
    } finally {
      setLoading(false);
    }
  }, [buildFilter]);

  React.useEffect(() => {
    void load();
  }, [load]);

  const hasFilters = !!(search || eventType !== "all" || severity !== "all" || fromDate || toDate);

  const clearFilters = () => {
    setSearch("");
    setDebouncedSearch("");
    setEventType("all");
    setSeverity("all");
    setFromDate("");
    setToDate("");
    setOffset(0);
  };

  const doExport = async (format: "csv" | "json") => {
    setExporting(format);
    try {
      const content = await api.exportEvents(buildFilter(false), format);
      const stamp = new Date().toISOString().replace(/[:T]/g, "-").slice(0, 19);
      downloadText(
        `nexlock-activity-${stamp}.${format}`,
        content,
        format === "csv" ? "text/csv" : "application/json",
      );
      toast.success(`Activity log exported as ${format.toUpperCase()}.`);
    } catch (e) {
      toast.error(errorMessage(e));
    } finally {
      setExporting(null);
    }
  };

  const items: SecurityEvent[] = page?.items ?? [];
  const total = page?.total ?? 0;
  const showingFrom = total === 0 ? 0 : offset + 1;
  const showingTo = Math.min(offset + items.length, total);
  const canPrev = offset > 0;
  const canNext = offset + PAGE_SIZE < total;

  return (
    <div>
      <PageHeader
        title="Activity Logs"
        description="Every security-relevant action recorded on this computer"
        actions={
          <>
            <Button variant="ghost" size="icon" aria-label="Refresh activity log" onClick={() => void load()}>
              <RefreshCw className={cn("h-4 w-4", loading && "animate-spin")} />
            </Button>
            <Button variant="secondary" loading={exporting === "csv"} disabled={!!exporting} onClick={() => doExport("csv")}>
              <FileSpreadsheet className="h-4 w-4" /> Export CSV
            </Button>
            <Button variant="secondary" loading={exporting === "json"} disabled={!!exporting} onClick={() => doExport("json")}>
              <FileJson className="h-4 w-4" /> Export JSON
            </Button>
          </>
        }
      />

      {loadError ? <Alert className="mb-4">{loadError}</Alert> : null}

      <div className="mb-4 grid grid-cols-2 gap-3.5 lg:grid-cols-4">
        <StatusTile
          icon={<History className="h-4 w-4" />}
          label="Total events"
          value={counts?.total ?? "-"}
          tone="accent"
        />
        <StatusTile
          icon={<SeverityIcon severity="info" className="h-4 w-4" />}
          label="Informational"
          value={counts?.info ?? "-"}
        />
        <StatusTile
          icon={<SeverityIcon severity="warning" className="h-4 w-4" />}
          label="Warnings"
          value={counts?.warning ?? "-"}
          tone="warning"
        />
        <StatusTile
          icon={<SeverityIcon severity="critical" className="h-4 w-4" />}
          label="Critical"
          value={counts?.critical ?? "-"}
          tone="danger"
        />
      </div>

      <Card>
        <div className="border-b border-border p-3.5">
          <div className="flex flex-col gap-2.5 lg:flex-row lg:items-center">
            <div className="relative flex-1 min-w-[180px]">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                placeholder="Search descriptions, applications, metadata"
                className="pl-8"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <Select
              value={eventType}
              onChange={(e) => {
                setEventType(e.target.value);
                setOffset(0);
              }}
              className="lg:w-[210px]"
              aria-label="Event type"
            >
              <option value="all">All event types</option>
              {EVENT_TYPE_OPTIONS.map((t) => (
                <option key={t} value={t}>
                  {eventLabel(t)}
                </option>
              ))}
            </Select>
            <Select
              value={severity}
              onChange={(e) => {
                setSeverity(e.target.value);
                setOffset(0);
              }}
              className="lg:w-[140px]"
              aria-label="Severity"
            >
              <option value="all">All severities</option>
              <option value="info">Info</option>
              <option value="warning">Warning</option>
              <option value="critical">Critical</option>
            </Select>
          </div>
          <div className="mt-2.5 flex flex-col gap-2.5 sm:flex-row sm:items-center">
            <div className="flex items-center gap-2 text-[12.5px] text-muted-foreground">
              <Filter className="h-3.5 w-3.5" /> Date range
            </div>
            <div className="flex items-center gap-2">
              <Input
                type="date"
                className="w-[150px]"
                value={fromDate}
                max={toDate || undefined}
                onChange={(e) => {
                  setFromDate(e.target.value);
                  setOffset(0);
                }}
                aria-label="From date"
              />
              <span className="text-[12px] text-muted-foreground">to</span>
              <Input
                type="date"
                className="w-[150px]"
                value={toDate}
                min={fromDate || undefined}
                onChange={(e) => {
                  setToDate(e.target.value);
                  setOffset(0);
                }}
                aria-label="To date"
              />
            </div>
            {hasFilters ? (
              <Button variant="ghost" size="sm" onClick={clearFilters} className="sm:ml-auto">
                <X className="h-3.5 w-3.5" /> Clear filters
              </Button>
            ) : null}
          </div>
        </div>

        {page === null ? (
          <PageSpinner />
        ) : items.length === 0 ? (
          <EmptyState
            icon={<History className="h-5 w-5" />}
            title={hasFilters ? "No events match these filters" : "No activity recorded yet"}
            description={
              hasFilters
                ? "Try widening the date range or clearing the search and filters."
                : "Unlocks, failed attempts, protection changes, and other security events will be recorded here."
            }
            action={
              hasFilters ? (
                <Button variant="secondary" size="sm" onClick={clearFilters}>
                  Clear filters
                </Button>
              ) : undefined
            }
          />
        ) : (
          <>
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left">
                <thead>
                  <tr className="border-b border-border text-[11.5px] uppercase tracking-wide text-muted-foreground">
                    <th className="px-4 py-2.5 font-medium">Time</th>
                    <th className="px-3 py-2.5 font-medium">Event</th>
                    <th className="px-3 py-2.5 font-medium">Severity</th>
                    <th className="px-3 py-2.5 font-medium">Application</th>
                    <th className="px-3 py-2.5 font-medium">Description</th>
                    <th className="w-8 px-3 py-2.5" />
                  </tr>
                </thead>
                <tbody>
                  {items.map((ev) => {
                    const isOpen = expanded === ev.id;
                    return (
                      <React.Fragment key={ev.id}>
                        <tr
                          className={cn(
                            "border-b border-border text-[13px] align-top transition-colors",
                            ev.metadata ? "cursor-pointer hover:bg-surface-muted/60" : "",
                          )}
                          onClick={() => {
                            if (ev.metadata) setExpanded(isOpen ? null : ev.id);
                          }}
                        >
                          <td className="whitespace-nowrap px-4 py-2.5 text-[12.5px] text-muted-foreground">
                            {formatDateTime(ev.createdAt)}
                          </td>
                          <td className="px-3 py-2.5">
                            <span className="inline-flex items-center gap-2 font-medium text-foreground">
                              <SeverityIcon severity={ev.severity} />
                              {eventLabel(ev.eventType)}
                            </span>
                          </td>
                          <td className="px-3 py-2.5">
                            <Badge
                              variant={
                                ev.severity === "critical"
                                  ? "danger"
                                  : ev.severity === "warning"
                                    ? "warning"
                                    : "neutral"
                              }
                            >
                              {ev.severity}
                            </Badge>
                          </td>
                          <td className="px-3 py-2.5 text-muted-foreground">
                            {ev.appName ?? <span className="text-muted-foreground/50">-</span>}
                          </td>
                          <td className="max-w-[420px] px-3 py-2.5 text-muted-foreground">
                            <span className="break-words">{ev.description}</span>
                          </td>
                          <td className="px-3 py-2.5 text-muted-foreground">
                            {ev.metadata ? (
                              <ChevronDown
                                className={cn("h-4 w-4 transition-transform", isOpen && "rotate-180")}
                              />
                            ) : null}
                          </td>
                        </tr>
                        {isOpen && ev.metadata ? (
                          <tr className="border-b border-border bg-surface-muted/50">
                            <td colSpan={6} className="px-4 py-3">
                              <div className="text-[11.5px] font-medium uppercase tracking-wide text-muted-foreground mb-1">
                                Metadata
                              </div>
                              <pre className="max-h-[180px] overflow-auto whitespace-pre-wrap break-all rounded-lg border border-border bg-surface p-3 font-mono text-[12px] text-foreground">
                                {formatMetadata(ev.metadata)}
                              </pre>
                            </td>
                          </tr>
                        ) : null}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>

            <div className="flex flex-col gap-2 border-t border-border px-4 py-3 text-[12.5px] text-muted-foreground sm:flex-row sm:items-center sm:justify-between">
              <div>
                Showing <span className="font-medium text-foreground">{showingFrom}</span>-
                <span className="font-medium text-foreground">{showingTo}</span> of{" "}
                <span className="font-medium text-foreground">{total}</span> events
              </div>
              <div className="flex items-center gap-2">
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!canPrev || loading}
                  onClick={() => setOffset((o) => Math.max(0, o - PAGE_SIZE))}
                >
                  <ChevronLeft className="h-3.5 w-3.5" /> Previous
                </Button>
                <Button
                  variant="secondary"
                  size="sm"
                  disabled={!canNext || loading}
                  onClick={() => setOffset((o) => o + PAGE_SIZE)}
                >
                  Next <ChevronRight className="h-3.5 w-3.5" />
                </Button>
              </div>
            </div>
          </>
        )}
      </Card>

      <div className="mt-3 flex items-center gap-2 text-[12px] text-muted-foreground">
        <Download className="h-3.5 w-3.5" />
        Exports include every event matching the current filters (up to 5,000 rows). Timestamps are stored in UTC.
      </div>
    </div>
  );
}

function formatMetadata(raw: string): string {
  try {
    return JSON.stringify(JSON.parse(raw), null, 2);
  } catch {
    return raw;
  }
}
