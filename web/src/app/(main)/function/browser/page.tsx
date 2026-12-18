"use client";

import * as React from "react";

import {
  ArrowLeftIcon,
  ArrowRightIcon,
  BotIcon,
  GlobeIcon,
  HandIcon,
  Loader2Icon,
  PlayIcon,
  PlusIcon,
  RotateCwIcon,
  ShieldAlertIcon,
  UndoIcon,
  XIcon,
} from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectLabel,
  SelectSeparator,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { useAuthedEventSource } from "@/hooks/use-authed-event-source";
import { api } from "@/lib/api";
import { MOCK } from "@/lib/mock/enabled";
import type { Conversation, SharedBrowserAction, SharedBrowserInput, SharedBrowserStatus, Task } from "@/lib/types";
import { cn } from "@/lib/utils";

// 共享浏览器实时画面：与 Agent 通过 browser MCP 驱动的是同一个 Chromium 实例。
// 画面通过 SSE 接收 CDP screencast JPEG 帧；遇到验证码、短信/邮箱 OTP 或双因素登录时，
// 操作员可点击「接管」亲自完成操作，点击「交还控制」后 Agent 将在同一标签页与会话中继续执行。

const EMPTY_STATUS: SharedBrowserStatus = {
  enabled: true,
  running: false,
  tabs: [],
  viewed: "",
  operator: false,
  agent: "",
  width: 1280,
  height: 800,
};

// CDP 修饰键位掩码：Alt=1, Ctrl=2, Meta=4, Shift=8。
function modifiers(e: { altKey: boolean; ctrlKey: boolean; metaKey: boolean; shiftKey: boolean }): number {
  return (e.altKey ? 1 : 0) | (e.ctrlKey ? 2 : 0) | (e.metaKey ? 4 : 0) | (e.shiftKey ? 8 : 0);
}

// keyDown 事件需要附带的输入字符：可打印单字符与回车。
function keyText(key: string): string | undefined {
  if (key.length === 1) return key;
  if (key === "Enter") return "\r";
  return undefined;
}

const BUTTONS: Record<number, "left" | "middle" | "right"> = { 0: "left", 1: "middle", 2: "right" };

function tabLabel(tab: { title: string; url: string }): string {
  const title = tab.title.trim();
  if (title) return title.length > 60 ? `${title.slice(0, 60)}…` : title;
  return tab.url || "新标签页";
}

function truncateLabel(text: string, max = 36): string {
  const trimmed = text.trim();
  return trimmed.length > max ? `${trimmed.slice(0, max)}…` : trimmed;
}

function scopePayload(scope: string): { task_id?: number; session_id?: string } | undefined {
  if (scope.startsWith("task-")) {
    const id = Number.parseInt(scope.slice(5), 10);
    if (Number.isInteger(id) && id > 0) return { task_id: id };
  }
  if (scope.startsWith("session-")) {
    const sid = scope.slice(8).trim();
    if (sid) return { session_id: sid };
  }
  return undefined;
}

export default function SharedBrowserPage() {
  const [status, setStatus] = React.useState<SharedBrowserStatus>(EMPTY_STATUS);
  const [frame, setFrame] = React.useState("");
  const [connected, setConnected] = React.useState(false);
  const [streamReady, setStreamReady] = React.useState(false);
  const [address, setAddress] = React.useState("");
  const [editingAddress, setEditingAddress] = React.useState(false);
  const [busy, setBusy] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [tasks, setTasks] = React.useState<Task[]>([]);
  const [conversations, setConversations] = React.useState<Conversation[]>([]);
  const [selectedScope, setSelectedScope] = React.useState("operator");
  const userPickedScopeRef = React.useRef(false);

  const viewRef = React.useRef<HTMLDivElement>(null);
  const imgRef = React.useRef<HTMLImageElement>(null);
  const queue = React.useRef<SharedBrowserInput[]>([]);
  const flushTimer = React.useRef<ReturnType<typeof setTimeout> | null>(null);
  const pressed = React.useRef(false);
  const lastMove = React.useRef(0);
  const operatorRef = React.useRef(false);
  operatorRef.current = status.operator;

  const viewedTab = status.tabs.find((tab) => tab.id === status.viewed);

  // 未处于手动编辑地址栏时，保持地址栏与当前选中标签页 URL 同步。
  React.useEffect(() => {
    if (!editingAddress) setAddress(viewedTab?.url ?? "");
  }, [viewedTab?.url, editingAddress]);

  // 卸载时清理待发送的输入批处理定时器。
  React.useEffect(() => {
    return () => {
      if (flushTimer.current) {
        clearTimeout(flushTimer.current);
        flushTimer.current = null;
      }
    };
  }, []);

  React.useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const taskParam = params.get("task_id")?.trim() ?? "";
    if (/^\d+$/.test(taskParam)) {
      const taskId = Number.parseInt(taskParam, 10);
      if (Number.isInteger(taskId) && taskId > 0) {
        userPickedScopeRef.current = true;
        setSelectedScope(`task-${taskId}`);
      }
    } else {
      const sessionParam = params.get("session_id")?.trim() ?? "";
      if (sessionParam) {
        userPickedScopeRef.current = true;
        setSelectedScope(`session-${sessionParam}`);
      }
    }

    if (MOCK) return;
    let alive = true;
    api
      .tasks()
      .then((r) => {
        if (!alive) return;
        setTasks(r.tasks.filter((t) => /^\d+$/.test(t.id) && Number(t.id) > 0));
      })
      .catch(() => undefined);
    api
      .conversations()
      .then((items) => {
        if (!alive) return;
        setConversations(items.filter((c) => Number.isInteger(c.id) && c.id > 0));
      })
      .catch(() => undefined);
    return () => {
      alive = false;
    };
  }, []);

  React.useEffect(() => {
    if (status.running && status.profile_scope && !userPickedScopeRef.current) {
      setSelectedScope(status.profile_scope);
    }
  }, [status.running, status.profile_scope]);

  // 先查询一次状态，确认后端已开启共享浏览器再建立 SSE 流（未开启时 stream 返回 409）。
  React.useEffect(() => {
    if (MOCK) return;
    let alive = true;
    api
      .browserStatus()
      .then((s) => {
        if (!alive) return;
        setStatus({ ...s, tabs: s.tabs ?? [] });
        setError(null);
        setStreamReady(s.enabled);
      })
      .catch((e: unknown) => {
        if (!alive) return;
        setError(e instanceof Error ? e.message : String(e));
      });
    return () => {
      alive = false;
    };
  }, []);

  useAuthedEventSource(!MOCK && streamReady ? "/api/browser/stream" : null, {
    onopen: () => setConnected(true),
    onerror: () => setConnected(false),
    onmessage: (e) => {
      try {
        const ev = JSON.parse(e.data) as
          | { type: "status"; status: SharedBrowserStatus }
          | { type: "frame"; data: string };
        if (ev.type === "status") {
          setStatus({ ...ev.status, tabs: ev.status.tabs ?? [] });
          if (!ev.status.running) setFrame("");
        } else if (ev.type === "frame") {
          setFrame(ev.data);
        }
      } catch {
        // 忽略格式异常的事件帧
      }
    },
  });

  const runAction = React.useCallback(async (fn: () => Promise<SharedBrowserStatus | undefined>) => {
    setBusy(true);
    setError(null);
    try {
      const s = await fn();
      if (s) setStatus({ ...s, tabs: s.tabs ?? [] });
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }, []);

  const control = React.useCallback(
    (action: SharedBrowserAction, target?: string) => runAction(() => api.browserControl(action, target)),
    [runAction],
  );

  const startScope = React.useCallback(
    (scope: string) =>
      runAction(async () => {
        const s = await api.browserStart(scopePayload(scope));
        setFrame("");
        if (s.enabled) setStreamReady(true);
        return s;
      }),
    [runAction],
  );

  // 将高频鼠标/键盘输入按 ~30ms 合并批量上报。
  const flush = React.useCallback(() => {
    flushTimer.current = null;
    const events = queue.current;
    queue.current = [];
    if (!events.length) return;
    api.browserInput(events).catch((e: unknown) => {
      setError(e instanceof Error ? e.message : String(e));
    });
  }, []);

  const send = React.useCallback(
    (ev: SharedBrowserInput) => {
      queue.current.push(ev);
      if (!flushTimer.current) flushTimer.current = setTimeout(flush, 30);
    },
    [flush],
  );

  // 将指针坐标归一化到 [0, 1]，由服务端映射到页面 CSS 像素尺寸。
  const point = (e: { clientX: number; clientY: number }) => {
    const r = imgRef.current?.getBoundingClientRect();
    if (!r || r.width === 0 || r.height === 0) return { x: 0, y: 0 };
    return { x: (e.clientX - r.left) / r.width, y: (e.clientY - r.top) / r.height };
  };

  const onMouseDown = (e: React.MouseEvent) => {
    e.preventDefault();
    viewRef.current?.focus();
    pressed.current = true;
    send({
      kind: "mouse",
      type: "mousePressed",
      ...point(e),
      button: BUTTONS[e.button] ?? "left",
      clickCount: e.detail || 1,
      modifiers: modifiers(e),
    });
  };

  const onMouseUp = (e: React.MouseEvent) => {
    e.preventDefault();
    pressed.current = false;
    send({
      kind: "mouse",
      type: "mouseReleased",
      ...point(e),
      button: BUTTONS[e.button] ?? "left",
      clickCount: e.detail || 1,
      modifiers: modifiers(e),
    });
  };

  const onMouseMove = (e: React.MouseEvent) => {
    // 未接管且未按住鼠标时不上报悬停移动，避免无意抢占控制权。
    if (!operatorRef.current && !pressed.current) return;
    const now = performance.now();
    if (now - lastMove.current < 40 && !pressed.current) return;
    lastMove.current = now;
    send({
      kind: "mouse",
      type: "mouseMoved",
      ...point(e),
      button: pressed.current ? "left" : "none",
      modifiers: modifiers(e),
    });
  };

  const onWheel = (e: React.WheelEvent) => {
    send({ kind: "wheel", ...point(e), deltaX: e.deltaX, deltaY: e.deltaY, modifiers: modifiers(e) });
  };

  const onKey = (type: "keyDown" | "keyUp") => (e: React.KeyboardEvent) => {
    // 保留 Ctrl/Cmd+C 与 Ctrl/Cmd+V 以便触发系统剪贴板与 onPaste。
    const mod = e.ctrlKey || e.metaKey;
    if (mod && (e.key === "v" || e.key === "c")) return;
    e.preventDefault();
    send({
      kind: "key",
      type,
      key: e.key,
      code: e.code,
      keyCode: e.keyCode,
      modifiers: modifiers(e),
      text: keyText(e.key),
    });
  };

  const onPaste = (e: React.ClipboardEvent) => {
    const text = e.clipboardData.getData("text");
    if (text) {
      e.preventDefault();
      send({ kind: "text", text });
    }
  };

  const submitAddress = (e: React.FormEvent) => {
    e.preventDefault();
    setEditingAddress(false);
    if (address.trim()) void control("goto", address.trim());
  };

  let holder: "operator" | "agent" | "idle" = "idle";
  if (status.operator) holder = "operator";
  else if (status.agent) holder = "agent";

  const currentScope = status.profile_scope ?? "";
  const isScopeChanged = !status.running || selectedScope !== currentScope;
  const isScopeLocked = status.running && (status.operator || Boolean(status.agent));
  const hasSelectedOption =
    selectedScope === "operator" ||
    tasks.some((t) => `task-${t.id}` === selectedScope) ||
    conversations.some((c) => `session-conv-${c.id}` === selectedScope);

  let placeholder: React.ReactNode;
  if (MOCK) {
    placeholder = <span>共享浏览器实时画面需要连接 ARTEX 后端。</span>;
  } else if (status.running) {
    placeholder = <span>正在等待首帧画面…</span>;
  } else {
    placeholder = (
      <>
        <span>
          共享浏览器会在 Agent 首次调用浏览器工具时自动启动；您也可以现在手动启动，以便在任务开始前预先登录目标系统。
        </span>
        {status.error && <span className="text-red-600 dark:text-red-400">{status.error}</span>}
        <Button size="sm" disabled={busy} onClick={() => void startScope(selectedScope)}>
          {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
          启动浏览器
        </Button>
      </>
    );
  }

  let scopeAction: React.ReactNode;
  if (!status.running) {
    scopeAction = (
      <Button size="sm" className="h-8" disabled={MOCK || busy} onClick={() => void startScope(selectedScope)}>
        {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <PlayIcon className="size-3.5" />}
        启动浏览器
      </Button>
    );
  } else if (isScopeChanged) {
    scopeAction = (
      <Button
        size="sm"
        variant="secondary"
        className="h-8"
        disabled={MOCK || busy || isScopeLocked}
        onClick={() => void startScope(selectedScope)}
      >
        {busy ? <Loader2Icon className="size-3.5 animate-spin" /> : <RotateCwIcon className="size-3.5" />}
        切换并重启
      </Button>
    );
  } else {
    scopeAction = <span className="text-muted-foreground text-xs">当前已使用此配置</span>;
  }

  let scopeHint: React.ReactNode = null;
  if (status.running && status.operator) {
    scopeHint = (
      <span className="text-amber-600 text-xs dark:text-amber-400">人工接管中，切换前请先点击「交还控制」</span>
    );
  } else if (status.running && status.agent) {
    scopeHint = <span className="text-muted-foreground text-xs">Agent 操控中，暂不可切换</span>;
  } else if (selectedScope === "operator") {
    scopeHint = (
      <span className="text-muted-foreground text-xs">
        提示：如需为任务预登录，请选择具体任务，否则任务运行时会切到 task-&lt;id&gt;。
      </span>
    );
  }

  return (
    <div className="flex flex-1 flex-col gap-3">
      <div className="flex flex-wrap items-end justify-between gap-2">
        <div>
          <h1 className="font-semibold text-xl tracking-tight">共享浏览器</h1>
          <p className="text-muted-foreground text-sm">
            实时查看 Agent 正在操控的浏览器；遇到验证码、OTP
            或登录拦截时可随时接管处理，完成后交还控制即可在同一标签页继续执行。
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {status.profile_scope && status.running && (
            <Badge variant="outline" className="font-mono text-xs">
              隔离配置：{status.profile_scope}
            </Badge>
          )}
          {holder === "operator" && (
            <Badge className="gap-1 bg-amber-500/15 text-amber-700 dark:text-amber-300">
              <HandIcon className="size-3" />
              人工接管中
            </Badge>
          )}
          {holder === "agent" && (
            <Badge variant="secondary" className="gap-1">
              <BotIcon className="size-3" />
              Agent 操控中：{status.agent}
            </Badge>
          )}
          {holder === "idle" && status.running && <Badge variant="outline">空闲</Badge>}
          {status.running && !connected && <Badge variant="outline">正在重连…</Badge>}
        </div>
      </div>

      {!status.enabled && (
        <div className="rounded-lg border p-4 text-muted-foreground text-sm">
          当前服务端未启用共享浏览器（默认关闭）。如需开启，请使用启动参数{" "}
          <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">-shared-browser</code> 或环境变量{" "}
          <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">ARTEX_SHARED_BROWSER=true</code>
          ；关闭状态下每次 Agent 运行均使用独立的无头浏览器。
        </div>
      )}

      {status.enabled && status.captcha && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border border-amber-500/50 bg-amber-500/10 px-3 py-2 text-sm">
          <ShieldAlertIcon className="size-4 text-amber-600 dark:text-amber-400" />
          <span>检测到页面存在人机验证（{status.captcha.kind}）。在您处理完成前，Agent 的页面交互操作将暂停等待。</span>
          {!status.operator && (
            <Button size="sm" className="ml-auto h-7" disabled={busy} onClick={() => void control("take")}>
              <HandIcon className="size-3.5" />
              立即接管
            </Button>
          )}
        </div>
      )}

      {status.enabled && (
        <div className="flex flex-wrap items-center gap-2 rounded-lg border bg-muted/20 px-3 py-2">
          <span className="font-medium text-muted-foreground text-xs">隔离配置</span>
          <Select
            value={selectedScope}
            onValueChange={(v) => {
              if (!v) return;
              userPickedScopeRef.current = true;
              setSelectedScope(v);
            }}
            disabled={MOCK || busy || isScopeLocked}
          >
            <SelectTrigger className="h-8 w-80 max-w-full text-xs">
              <SelectValue placeholder="选择隔离配置" />
            </SelectTrigger>
            <SelectContent>
              {!hasSelectedOption && (
                <>
                  <SelectGroup>
                    <SelectLabel>当前/指定配置</SelectLabel>
                    <SelectItem value={selectedScope} className="font-mono text-xs">
                      {selectedScope}
                    </SelectItem>
                  </SelectGroup>
                  <SelectSeparator />
                </>
              )}
              <SelectGroup>
                <SelectLabel>任务（与对应任务共享登录态）</SelectLabel>
                {tasks.length > 0 ? (
                  tasks.map((t) => (
                    <SelectItem key={t.id} value={`task-${t.id}`} className="text-xs">
                      #{t.id} {truncateLabel(t.name?.trim() || t.description?.trim() || "未命名任务")}
                      {t.status === "running" ? " (运行中)" : ""}
                    </SelectItem>
                  ))
                ) : (
                  <div className="px-2 py-1 text-muted-foreground text-xs">暂无任务</div>
                )}
              </SelectGroup>
              <SelectSeparator />
              <SelectGroup>
                <SelectLabel>对话会话</SelectLabel>
                {conversations.length > 0 ? (
                  conversations.map((c) => (
                    <SelectItem key={c.id} value={`session-conv-${c.id}`} className="text-xs">
                      对话 #{c.id} {truncateLabel(c.title?.trim() || "未命名对话")}
                    </SelectItem>
                  ))
                ) : (
                  <div className="px-2 py-1 text-muted-foreground text-xs">暂无对话</div>
                )}
              </SelectGroup>
              <SelectSeparator />
              <SelectGroup>
                <SelectLabel>独立会话</SelectLabel>
                <SelectItem value="operator" className="text-xs">
                  operator（不与任务共享）
                </SelectItem>
              </SelectGroup>
            </SelectContent>
          </Select>

          {scopeAction}
          {scopeHint}
        </div>
      )}

      {status.enabled && (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            title="后退"
            disabled={!status.running || busy}
            onClick={() => void control("back")}
          >
            <ArrowLeftIcon className="size-4" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            title="前进"
            disabled={!status.running || busy}
            onClick={() => void control("forward")}
          >
            <ArrowRightIcon className="size-4" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            title="刷新"
            disabled={!status.running || busy}
            onClick={() => void control("reload")}
          >
            <RotateCwIcon className="size-4" />
          </Button>
          <form className="min-w-56 flex-1" onSubmit={submitAddress}>
            <Input
              className="h-8 font-mono text-xs"
              value={address}
              placeholder="输入地址，例如 https://example.com"
              disabled={!status.running}
              onFocus={() => setEditingAddress(true)}
              onBlur={() => setEditingAddress(false)}
              onChange={(e) => setAddress(e.target.value)}
            />
          </form>
          {status.tabs.length > 0 && (
            <Select value={status.viewed} onValueChange={(v) => v && void control("select_tab", v)}>
              <SelectTrigger className="h-8 w-56 text-xs">
                <SelectValue placeholder="切换标签页" />
              </SelectTrigger>
              <SelectContent>
                {status.tabs.map((tab) => (
                  <SelectItem key={tab.id} value={tab.id} className="text-xs">
                    {tabLabel(tab)}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          )}
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            title="新建标签页"
            disabled={!status.running || busy}
            onClick={() => void control("new_tab", "")}
          >
            <PlusIcon className="size-4" />
          </Button>
          <Button
            size="icon"
            variant="outline"
            className="size-8"
            title="关闭当前标签页"
            disabled={!status.running || busy || !status.viewed}
            onClick={() => void control("close_tab")}
          >
            <XIcon className="size-4" />
          </Button>
          {status.running &&
            (status.operator ? (
              <Button size="sm" className="h-8" disabled={busy} onClick={() => void control("release")}>
                <UndoIcon className="size-3.5" />
                交还控制
              </Button>
            ) : (
              <Button size="sm" variant="outline" className="h-8" disabled={busy} onClick={() => void control("take")}>
                <HandIcon className="size-3.5" />
                接管
              </Button>
            ))}
        </div>
      )}

      {error && <div className="text-red-600 text-sm dark:text-red-400">{error}</div>}

      {status.enabled && (
        <div
          ref={viewRef}
          // biome-ignore lint/a11y/noNoninteractiveTabindex: live view receives remote keyboard input.
          tabIndex={0}
          role="application"
          aria-label="共享浏览器实时画面"
          className={cn(
            "relative overflow-hidden rounded-lg border bg-muted/30 outline-none",
            status.operator ? "ring-2 ring-amber-500/70" : "focus:ring-2 focus:ring-ring",
          )}
          onKeyDown={onKey("keyDown")}
          onKeyUp={onKey("keyUp")}
          onPaste={onPaste}
          onContextMenu={(e) => e.preventDefault()}
        >
          {status.running && frame ? (
            // biome-ignore lint/performance/noImgElement: live JPEG screencast stream.
            <img
              ref={imgRef}
              alt="共享浏览器实时画面"
              src={`data:image/jpeg;base64,${frame}`}
              draggable={false}
              className="block h-auto w-full select-none"
              style={{ aspectRatio: `${status.width} / ${status.height}` }}
              onMouseDown={onMouseDown}
              onMouseUp={onMouseUp}
              onMouseMove={onMouseMove}
              onWheel={onWheel}
            />
          ) : (
            <div
              className="flex w-full flex-col items-center justify-center gap-3 p-8 text-center text-muted-foreground text-sm"
              style={{ aspectRatio: `${status.width} / ${status.height}` }}
            >
              <GlobeIcon className="size-10 opacity-40" />
              {placeholder}
            </div>
          )}
        </div>
      )}

      {status.enabled && status.running && (
        <p className="text-muted-foreground text-xs">
          {status.operator
            ? "在画面中点击或输入即可直接操作页面；点击「交还控制」前，Agent 的浏览器工具将保持暂停。"
            : "在画面中点击或输入将自动接管控制权；处理完成后点击「交还控制」，Agent 将在同一标签页与会话中继续执行。"}
        </p>
      )}
    </div>
  );
}
