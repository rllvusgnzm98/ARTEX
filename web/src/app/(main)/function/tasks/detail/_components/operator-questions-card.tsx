"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  ChevronDownIcon,
  ChevronUpIcon,
  HelpCircleIcon,
  ImageIcon,
  SendIcon,
  XIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Dialog, DialogContent, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { type OperatorQuestion, operatorQuestionsApi } from "@/lib/operator-questions";
import { setVisibleInterval } from "@/lib/polling";

function fmtTime(iso?: string): string {
  if (!iso) return "";
  try {
    return new Date(iso).toLocaleString("zh-CN");
  } catch {
    return iso;
  }
}

function fmtSize(bytes?: number): string {
  if (!bytes || bytes <= 0) return "";
  if (bytes >= 1 << 20) return `${(bytes / (1 << 20)).toFixed(1)} MB`;
  if (bytes >= 1 << 10) return `${(bytes / (1 << 10)).toFixed(1)} KB`;
  return `${bytes} B`;
}

function AttachmentPreview({ taskId, question }: { taskId: string; question: OperatorQuestion }) {
  const [url, setUrl] = React.useState<string | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [failed, setFailed] = React.useState(false);
  const [zoomOpen, setZoomOpen] = React.useState(false);

  React.useEffect(() => {
    if (!question.attachment_path) return;
    let active = true;
    let created: string | null = null;
    setLoading(true);
    setFailed(false);
    operatorQuestionsApi
      .fetchAttachmentBlob(taskId, question.id)
      .then((blob) => {
        if (!active) return;
        if (!blob) {
          setFailed(true);
          return;
        }
        created = URL.createObjectURL(blob);
        setUrl(created);
      })
      .catch(() => {
        if (active) setFailed(true);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
      if (created) URL.revokeObjectURL(created);
    };
  }, [taskId, question.id, question.attachment_path]);

  if (!question.attachment_path) return null;

  return (
    <>
      <div className="mt-2 flex flex-col gap-1.5">
        <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <ImageIcon className="size-3.5" />
          <span className="font-mono">{question.attachment_name || question.attachment_path}</span>
          {question.attachment_size ? <span>({fmtSize(question.attachment_size)})</span> : null}
        </div>
        {loading && (
          <div className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <Spinner className="size-3" /> 正在加载截图附件…
          </div>
        )}
        {failed && <p className="text-xs text-muted-foreground">截图附件加载失败或已被清理</p>}
        {url && (
          <button
            type="button"
            onClick={() => setZoomOpen(true)}
            className="group relative w-fit max-w-full overflow-hidden rounded-md border bg-muted/30 text-left transition hover:border-primary/60"
            title="点击查看大图"
          >
            {/* biome-ignore lint/performance/noImgElement: authenticated blob preview */}
            <img
              src={url}
              alt={question.attachment_name || "操作员求助截图"}
              className="max-h-56 max-w-full object-contain"
            />
          </button>
        )}
      </div>

      {url && (
        <Dialog open={zoomOpen} onOpenChange={setZoomOpen}>
          <DialogContent className="max-w-4xl">
            <DialogHeader>
              <DialogTitle className="font-mono text-sm">
                {question.attachment_name || "附件截图"} · 意图 #{question.intent_id}
              </DialogTitle>
            </DialogHeader>
            <div className="flex max-h-[75vh] items-center justify-center overflow-auto rounded-md bg-muted/20 p-2">
              {/* biome-ignore lint/performance/noImgElement: authenticated blob preview */}
              <img src={url} alt={question.attachment_name || "操作员求助截图"} className="max-h-[70vh] object-contain" />
            </div>
          </DialogContent>
        </Dialog>
      )}
    </>
  );
}

export function OperatorQuestionsCard({ taskId }: { taskId: string }) {
  const [questions, setQuestions] = React.useState<OperatorQuestion[]>([]);
  const [drafts, setDrafts] = React.useState<Record<number, string>>({});
  const [busyId, setBusyId] = React.useState<number | null>(null);
  const [historyOpen, setHistoryOpen] = React.useState(false);

  const load = React.useCallback(async () => {
    if (!taskId) return;
    try {
      const list = await operatorQuestionsApi.list(taskId);
      setQuestions(list);
    } catch {
      // Best-effort polling; next visible tick retries automatically.
    }
  }, [taskId]);

  React.useEffect(() => {
    void load();
    return setVisibleInterval(load, 5000);
  }, [load]);

  const pending = React.useMemo(() => questions.filter((q) => q.status === "pending"), [questions]);
  const resolved = React.useMemo(() => questions.filter((q) => q.status !== "pending"), [questions]);

  if (pending.length === 0 && resolved.length === 0) {
    return null;
  }

  async function submitAnswer(q: OperatorQuestion) {
    const text = (drafts[q.id] ?? "").trim();
    if (!text) {
      toast.error("请输入回复内容");
      return;
    }
    if (busyId !== null) return;
    setBusyId(q.id);
    try {
      const res = await operatorQuestionsApi.answer(taskId, q.id, text);
      setDrafts((prev) => {
        const next = { ...prev };
        delete next[q.id];
        return next;
      });
      toast.success(
        res.resumed
          ? `已回复意图 #${q.intent_id}，Worker 已恢复执行`
          : `已记录人工回复（意图 #${q.intent_id} 当前状态：${res.intent_state || "非暂停"}）`,
      );
      await load();
    } catch (e) {
      toast.error(`提交回复失败：${(e as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  async function dismissQuestion(q: OperatorQuestion) {
    if (busyId !== null) return;
    setBusyId(q.id);
    try {
      await operatorQuestionsApi.dismiss(taskId, q.id);
      toast.success(`已忽略人工求助 #${q.id}`);
      await load();
    } catch (e) {
      toast.error(`操作失败：${(e as Error).message}`);
    } finally {
      setBusyId(null);
    }
  }

  return (
    <Card
      className={
        pending.length > 0
          ? "mb-4 border-amber-500/50 bg-amber-500/[0.04]"
          : "mb-4 border-border/80 bg-card/60"
      }
    >
      <CardHeader className="flex flex-row items-center justify-between gap-2 px-4 py-3">
        <div className="flex min-w-0 items-center gap-2">
          <HelpCircleIcon
            className={pending.length > 0 ? "size-4 shrink-0 text-amber-600 dark:text-amber-400" : "size-4 shrink-0 text-muted-foreground"}
          />
          <CardTitle className="text-sm font-semibold">人工协同求助（ask_operator）</CardTitle>
          {pending.length > 0 ? (
            <Badge className="bg-amber-500 text-white hover:bg-amber-500">待回复 {pending.length}</Badge>
          ) : (
            <Badge variant="secondary">已处理 {resolved.length}</Badge>
          )}
        </div>
        {resolved.length > 0 && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-7 gap-1 px-2 text-xs text-muted-foreground"
            onClick={() => setHistoryOpen((v) => !v)}
          >
            {historyOpen ? <ChevronUpIcon className="size-3.5" /> : <ChevronDownIcon className="size-3.5" />}
            历史记录 ({resolved.length})
          </Button>
        )}
      </CardHeader>

      {(pending.length > 0 || historyOpen) && (
        <CardContent className="flex flex-col gap-3 px-4 pt-0 pb-4">
          {pending.length > 0 && (
            <CardDescription className="text-xs">
              Worker 因需要人工协助而暂停执行；提交回复后将自动把答复注入该意图并继续运行。
            </CardDescription>
          )}

          {pending.map((q) => {
            const submitting = busyId === q.id;
            const draft = drafts[q.id] ?? "";
            return (
              <div key={q.id} className="rounded-lg border border-amber-500/35 bg-background p-3 shadow-xs">
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <Badge variant="outline" className="font-mono text-[11px]">
                    意图 #{q.intent_id}
                  </Badge>
                  <span>#{q.id}</span>
                  <span>{fmtTime(q.created_at)}</span>
                </div>

                {q.target_derived_hosts && q.target_derived_hosts.length > 0 && (
                  <div
                    className="mt-2 flex items-start gap-1.5 rounded-md border border-amber-500/50 bg-amber-500/10 px-2.5 py-1.5 text-xs text-amber-800 dark:text-amber-300"
                    title="该问题引用了不在当前任务目标中的主机地址，可能来自目标页面/响应内容，执行命令前请谨慎核验。"
                  >
                    <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
                    <span className="[overflow-wrap:anywhere]">
                      包含来自目标内容的外部主机：{q.target_derived_hosts.join(", ")}（请核验后再执行）
                    </span>
                  </div>
                )}

                <p className="mt-2 whitespace-pre-wrap text-sm leading-relaxed [overflow-wrap:anywhere]">{q.question}</p>

                <AttachmentPreview taskId={taskId} question={q} />

                <div className="mt-3 flex flex-col gap-2">
                  <Textarea
                    rows={2}
                    value={draft}
                    onChange={(e) => setDrafts((prev) => ({ ...prev, [q.id]: e.target.value }))}
                    onKeyDown={(e) => {
                      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
                        e.preventDefault();
                        void submitAnswer(q);
                      }
                    }}
                    placeholder="输入验证码、OTP、命令回显或人工决策（Ctrl/Cmd + Enter 提交）"
                    disabled={submitting}
                    className="min-h-[60px] text-sm"
                  />
                  <div className="flex items-center justify-end gap-2">
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      disabled={submitting}
                      onClick={() => void dismissQuestion(q)}
                    >
                      <XIcon className="size-3.5" /> 忽略
                    </Button>
                    <Button
                      type="button"
                      size="sm"
                      disabled={submitting || !draft.trim()}
                      onClick={() => void submitAnswer(q)}
                    >
                      {submitting ? <Spinner className="size-3.5" /> : <SendIcon className="size-3.5" />}
                      提交回复并恢复执行
                    </Button>
                  </div>
                </div>
              </div>
            );
          })}

          {historyOpen && resolved.length > 0 && (
            <div className="flex flex-col gap-2 border-t pt-2">
              {resolved.map((q) => (
                <div key={q.id} className="rounded-md border bg-muted/20 p-2.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2 text-muted-foreground">
                    <CheckCircle2Icon className="size-3.5 text-emerald-600 dark:text-emerald-400" />
                    <Badge variant="outline" className="font-mono text-[10px]">
                      意图 #{q.intent_id}
                    </Badge>
                    <Badge variant="secondary" className="text-[10px]">
                      {q.status === "answered" ? "已回复" : "已忽略"}
                    </Badge>
                    <span>{fmtTime(q.answered_at || q.created_at)}</span>
                  </div>
                  <p className="mt-1.5 whitespace-pre-wrap text-foreground/90 [overflow-wrap:anywhere]">{q.question}</p>
                  <AttachmentPreview taskId={taskId} question={q} />
                  {q.answer && (
                    <div className="mt-1.5 rounded bg-background/80 px-2 py-1 text-foreground">
                      <span className="font-medium text-muted-foreground">回复：</span>
                      <span className="whitespace-pre-wrap [overflow-wrap:anywhere]">{q.answer}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </CardContent>
      )}
    </Card>
  );
}
