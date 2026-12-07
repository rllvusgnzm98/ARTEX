"use client";

import * as React from "react";

import { Button } from "@/components/ui/button";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type { PendingScopeRow, PolicyChangeRequest } from "@/lib/types";

import { fmtTime } from "./format";

// AI 提议的策略变更审批：展示 proposed/recommended 与理由，操作者接受 /
// 拒绝 / 自定义 patch（JSON 文本框，提交 custom）。
function PolicyRequestSection({ taskId }: { taskId: string }) {
  const [rows, setRows] = React.useState<PolicyChangeRequest[]>([]);
  const [notice, setNotice] = React.useState<string | null>(null);
  const [customFor, setCustomFor] = React.useState<number | null>(null);
  const [customText, setCustomText] = React.useState("");

  const load = React.useCallback(() => {
    api
      .policyRequests(taskId, true)
      .then(setRows)
      .catch((err: unknown) => setNotice(err instanceof Error ? err.message : String(err)));
  }, [taskId]);

  React.useEffect(() => {
    load();
    return setVisibleInterval(load, 15000);
  }, [load]);

  const decide = (id: number, action: "approve" | "reject" | "custom") => {
    setNotice(null);
    let overrides: Record<string, unknown> | undefined;
    if (action === "custom") {
      try {
        overrides = JSON.parse(customText || "{}");
      } catch {
        setNotice("自定义 patch 不是合法 JSON");
        return;
      }
      setCustomFor(null);
    }
    api
      .decidePolicyRequest(id, action, overrides)
      .then(() => load())
      .catch((err: unknown) => setNotice(err instanceof Error ? err.message : String(err)));
  };

  const statusLabel: Record<PolicyChangeRequest["status"], string> = {
    pending: "待审批",
    approved: "已批准",
    rejected: "已拒绝",
    custom: "自定义批准",
  };

  return (
    <div className="flex flex-col gap-3">
      <h2 className="text-sm font-medium">策略变更审批</h2>
      {notice ? <p className="text-destructive text-xs">{notice}</p> : null}
      <div className="flex flex-col gap-2">
        {rows.length === 0 ? (
          <p className="text-muted-foreground text-sm">暂无策略变更请求</p>
        ) : (
          rows.map((r) => (
            <div key={r.id} className="rounded-md border p-3">
              <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                <span className="font-mono">#{r.id}</span>
                <span>{statusLabel[r.status] ?? r.status}</span>
                <span>{fmtTime(r.created_at)}</span>
              </div>
              <p className="mt-1 text-sm">{r.reason}</p>
              <div className="mt-2 grid gap-2 sm:grid-cols-2">
                <div>
                  <div className="mb-1 text-xs font-medium text-muted-foreground">提议 patch</div>
                  <pre className="rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                    {JSON.stringify(r.proposed, null, 2)}
                  </pre>
                </div>
                <div>
                  <div className="mb-1 text-xs font-medium text-muted-foreground">AI 建议值</div>
                  <pre className="rounded border bg-muted/40 p-2 font-mono text-[11px] whitespace-pre-wrap">
                    {JSON.stringify(r.recommended, null, 2)}
                  </pre>
                </div>
              </div>
              {r.status === "pending" ? (
                <div className="mt-2 flex flex-col gap-2">
                  <div className="flex gap-2">
                    <Button size="sm" onClick={() => decide(r.id, "approve")}>
                      接受建议
                    </Button>
                    <Button size="sm" variant="outline" onClick={() => decide(r.id, "reject")}>
                      拒绝
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      onClick={() => {
                        setCustomFor(r.id);
                        setCustomText(JSON.stringify(r.proposed, null, 2));
                      }}
                    >
                      自定义
                    </Button>
                  </div>
                  {customFor === r.id && (
                    <div className="flex items-start gap-2">
                      <textarea
                        value={customText}
                        onChange={(e) => setCustomText(e.target.value)}
                        rows={4}
                        className="w-full rounded-md border bg-background p-2 font-mono text-xs"
                        placeholder='{"max_target_intents": 24}'
                      />
                      <Button size="sm" onClick={() => decide(r.id, "custom")}>
                        提交自定义
                      </Button>
                    </div>
                  )}
                </div>
              ) : (
                r.decided_value && (
                  <p className="mt-2 text-xs text-muted-foreground">
                    生效 patch：<code className="font-mono">{JSON.stringify(r.decided_value)}</code>
                  </p>
                )
              )}
            </div>
          ))
        )}
      </div>
    </div>
  );
}

export function PendingScopeTab({
  taskId,
}: {
  taskId?: string;
}) {
  const [items, setItems] = React.useState<PendingScopeRow[]>([]);
  const [loading, setLoading] = React.useState(false);
  const [notice, setNotice] = React.useState<string | null>(null);

  const load = React.useCallback(() => {
    if (!taskId) {
      setItems([]);
      return;
    }
    setLoading(true);
    api
      .pendingScope(taskId, true)
      .then(setItems)
      .catch((err: unknown) => {
        setNotice(err instanceof Error ? err.message : String(err));
      })
      .finally(() => setLoading(false));
  }, [taskId]);

  React.useEffect(() => {
    load();
  }, [load]);

  const decide = (row: PendingScopeRow, action: "approve" | "dismiss") => {
    setNotice(null);
    api
      .decidePendingScope(row.id, action)
      .then(() => load())
      .catch((err: unknown) => {
        setNotice(err instanceof Error ? err.message : String(err));
      });
  };

  if (!taskId) {
    return <p className="text-muted-foreground text-sm">选择一个任务后可审批待授权网段。</p>;
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <h2 className="text-sm font-medium">待授权网段</h2>
        <Button size="sm" variant="outline" className="ml-auto" onClick={load} disabled={loading}>
          刷新
        </Button>
      </div>
      {notice ? <p className="text-muted-foreground text-xs">{notice}</p> : null}
      <div className="overflow-x-auto rounded-md border">
        <table className="w-full text-left text-sm">
          <thead className="bg-muted/50 text-muted-foreground">
            <tr>
              <th className="px-3 py-2 font-medium">网段</th>
              <th className="px-3 py-2 font-medium">状态</th>
              <th className="px-3 py-2 font-medium">命中</th>
              <th className="px-3 py-2 font-medium">首次发现</th>
              <th className="px-3 py-2 font-medium">操作</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 ? (
              <tr>
                <td className="text-muted-foreground px-3 py-6 text-center" colSpan={5}>
                  {loading ? "加载中…" : "暂无待授权网段"}
                </td>
              </tr>
            ) : (
              items.map((row) => (
                <tr key={row.id} className="border-t">
                  <td className="px-3 py-2 font-mono">{row.value}</td>
                  <td className="px-3 py-2">{row.status}</td>
                  <td className="px-3 py-2">{row.hits}</td>
                  <td className="px-3 py-2 whitespace-nowrap">{fmtTime(row.first_seen)}</td>
                  <td className="px-3 py-2">
                    {row.status === "pending" ? (
                      <div className="flex gap-2">
                        <Button size="sm" onClick={() => decide(row, "approve")}>
                          批准
                        </Button>
                        <Button size="sm" variant="outline" onClick={() => decide(row, "dismiss")}>
                          忽略
                        </Button>
                      </div>
                    ) : (
                      "—"
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <PolicyRequestSection taskId={taskId} />
    </div>
  );
}
