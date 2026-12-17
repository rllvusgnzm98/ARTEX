"use client";

import * as React from "react";

import Link from "next/link";

import {
  Background,
  BackgroundVariant,
  Controls,
  MiniMap,
  ReactFlow,
  ReactFlowProvider,
  useEdgesState,
  useNodesState,
  useReactFlow,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import {
  Activity,
  Crosshair,
  Crown,
  Download,
  ExternalLink,
  FileText,
  Focus,
  GitFork,
  KeyRound,
  LayoutGrid,
  Network,
  Pause,
  Play,
  RefreshCw,
  Route,
  Search,
  Server,
  ShieldAlert,
  Terminal,
  WifiOff,
  X,
} from "lucide-react";
import { useTheme } from "next-themes";
import { toast } from "sonner";

import { StatusBadge } from "@/components/status-badge";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { api } from "@/lib/api";
import { setVisibleInterval } from "@/lib/polling";
import type {
  IntranetNode,
  IntranetTopology,
  TopologyControlStatus,
  TopologyDeviceType,
  TopologyOSFamily,
} from "@/lib/types";
import { cn } from "@/lib/utils";

import { exportTopologyPng, exportTopologySvg } from "./topology-export";
import "./topology-flow.css";
import {
  controlMeta,
  controlStatusOf,
  DeviceTypeIcon,
  deviceTypeLabel,
  healthFlagLabel,
  isControlledStatus,
  levelLabel,
  OsBadge,
  osFamilyLabel,
} from "./topology-icons";
import {
  computeAttackPath,
  type LayoutResult,
  layoutNetworkTopology,
  type TopologyFlowEdge,
  type TopologyFlowNode,
} from "./topology-layout";
import { TOPO_EDGE_TYPES, TOPO_NODE_TYPES } from "./topology-nodes";

function TopologyCanvasInner({
  layout,
  layoutVersion,
  onClearSelection,
}: {
  layout: LayoutResult;
  layoutVersion: number;
  onClearSelection: () => void;
}) {
  const { fitView } = useReactFlow();
  const [nodes, setNodes, onNodesChange] = useNodesState<TopologyFlowNode>([
    ...layout.zoneNodes,
    ...layout.deviceNodes,
  ]);
  const [edges, setEdges, onEdgesChange] = useEdgesState<TopologyFlowEdge>(layout.edges);

  const prevLayoutMetaRef = React.useRef<{ version: number; sig: string }>({
    version: layoutVersion,
    sig: "",
  });

  React.useEffect(() => {
    const structSig = [
      layout.zoneNodes.map((z) => `${z.id}:${z.data.width}x${z.data.height}`).join(","),
      layout.deviceNodes.map((d) => d.id).join(","),
    ].join("|");
    const shouldResetPositions =
      layoutVersion !== prevLayoutMetaRef.current.version || structSig !== prevLayoutMetaRef.current.sig;
    prevLayoutMetaRef.current = { version: layoutVersion, sig: structSig };

    setNodes((prev) => {
      if (shouldResetPositions || prev.length === 0) {
        return [...layout.zoneNodes, ...layout.deviceNodes];
      }
      const posById = new Map(prev.map((p) => [p.id, p.position]));
      return [
        ...layout.zoneNodes,
        ...layout.deviceNodes.map((dn) => ({
          ...dn,
          position: posById.get(dn.id) ?? dn.position,
        })),
      ];
    });
    setEdges(layout.edges);
  }, [layout, layoutVersion, setNodes, setEdges]);

  const didInitialFitRef = React.useRef(false);
  const lastLayoutVerRef = React.useRef(layoutVersion);
  React.useEffect(() => {
    const forceReset = layoutVersion !== lastLayoutVerRef.current;
    lastLayoutVerRef.current = layoutVersion;
    if (!didInitialFitRef.current && layout.deviceNodes.length > 0) {
      didInitialFitRef.current = true;
      requestAnimationFrame(() => {
        void fitView({ padding: 0.14, duration: 240 });
      });
    } else if (forceReset && layout.deviceNodes.length > 0) {
      requestAnimationFrame(() => {
        void fitView({ padding: 0.14, duration: 280 });
      });
    }
  }, [layout.deviceNodes.length, layoutVersion, fitView]);

  return (
    <ReactFlow
      nodes={nodes}
      edges={edges}
      nodeTypes={TOPO_NODE_TYPES}
      edgeTypes={TOPO_EDGE_TYPES}
      onNodesChange={onNodesChange}
      onEdgesChange={onEdgesChange}
      onPaneClick={onClearSelection}
      minZoom={0.2}
      maxZoom={2}
      nodesConnectable={false}
      proOptions={{ hideAttribution: true }}
      className="topo-flow-canvas"
    >
      <Background variant={BackgroundVariant.Dots} gap={18} size={1} />
      <Controls showInteractive={false} />
      <MiniMap
        pannable
        zoomable
        nodeColor={(n) => {
          if (n.type === "subnetZone") return "transparent";
          const dc = n.data as { node?: IntranetNode } | undefined;
          if (!dc?.node) return "#94a3b8";
          return controlMeta(controlStatusOf(dc.node)).accentColor;
        }}
        nodeStrokeColor={(n) => (n.type === "subnetZone" ? "transparent" : "#64748b")}
      />
    </ReactFlow>
  );
}

export function TopologyTab({
  taskId,
  isRunning = false,
  onNavigateTab,
}: {
  taskId: string;
  isRunning?: boolean;
  onNavigateTab?: (tab: string) => void;
}) {
  const { resolvedTheme } = useTheme();
  const isDark = resolvedTheme === "dark";

  const [data, setData] = React.useState<IntranetTopology | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [error, setError] = React.useState<string | null>(null);
  const [liveRefresh, setLiveRefresh] = React.useState(true);
  const [selectedId, setSelectedId] = React.useState<string | null>(null);
  const [focusAttackPath, setFocusAttackPath] = React.useState(false);
  const [layoutVersion, setLayoutVersion] = React.useState(0);

  // Filters
  const [query, setQuery] = React.useState("");
  const [statusFilter, setStatusFilter] = React.useState<string>("all");
  const [deviceFilter, setDeviceFilter] = React.useState<string>("all");
  const [osFilter, setOsFilter] = React.useState<string>("all");
  const [segmentFilter, setSegmentFilter] = React.useState<string>("all");

  const sigRef = React.useRef("");
  const mountedRef = React.useRef(true);
  React.useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const load = React.useCallback(
    (manual = false) => {
      if (manual) setLoading(true);
      api
        .intranetTopology(taskId)
        .then((res) => {
          if (!mountedRef.current) return;
          const sig = JSON.stringify({ nodes: res.nodes, edges: res.edges, segments: res.segments });
          if (sig !== sigRef.current || manual) {
            sigRef.current = sig;
            setData(res);
          }
          setError(null);
          setLoading(false);
        })
        .catch((err) => {
          if (!mountedRef.current) return;
          setError((err as Error).message || "拓扑数据加载失败");
          setLoading(false);
        });
    },
    [taskId],
  );

  React.useEffect(() => {
    sigRef.current = "";
    setSelectedId(null);
    load(true);
  }, [load]);

  React.useEffect(() => {
    if (!isRunning || !liveRefresh) return;
    return setVisibleInterval(() => load(false), 4000);
  }, [isRunning, liveRefresh, load]);

  const nodes = data?.nodes ?? [];
  const edges = data?.edges ?? [];
  const segments = data?.segments ?? [];

  const nodeById = React.useMemo(() => {
    const m = new Map<string, IntranetNode>();
    for (const n of nodes) m.set(n.id, n);
    return m;
  }, [nodes]);

  const visibleNodeIds = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    const matched = new Set<string>();
    const hasFilter =
      q !== "" || statusFilter !== "all" || deviceFilter !== "all" || osFilter !== "all" || segmentFilter !== "all";

    for (const n of nodes) {
      if (n.is_callback || n.id === "platform") {
        matched.add(n.id);
        continue;
      }
      const st = controlStatusOf(n);
      if (statusFilter === "controlled" && !isControlledStatus(st)) continue;
      if (statusFilter !== "all" && statusFilter !== "controlled" && st !== statusFilter) continue;
      if (deviceFilter !== "all" && (n.device_type ?? "unknown") !== deviceFilter) continue;
      if (osFilter !== "all" && (n.os_family ?? "unknown") !== osFilter) continue;
      if (segmentFilter !== "all" && n.segment !== segmentFilter) continue;

      if (q !== "") {
        const hay = [
          n.ip,
          ...(n.nic_ips ?? []),
          n.hostname ?? "",
          n.segment ?? "",
          n.device_role ?? "",
          n.os_version ?? "",
          n.control_method ?? "",
          n.ad_domain ?? "",
          ...(n.services ?? []).map((s) => `${s.port} ${s.service ?? ""}`),
        ]
          .join(" ")
          .toLowerCase();
        if (!hay.includes(q)) continue;
      }
      matched.add(n.id);
    }

    if (!hasFilter && matched.size === 0) {
      for (const n of nodes) matched.add(n.id);
    }
    return matched;
  }, [nodes, query, statusFilter, deviceFilter, osFilter, segmentFilter]);

  const attackPath = React.useMemo(() => {
    if (!focusAttackPath || !selectedId) return null;
    return computeAttackPath(selectedId, edges);
  }, [focusAttackPath, selectedId, edges]);

  const handleSelectNode = React.useCallback((id: string) => {
    setSelectedId((prev) => (prev === id ? prev : id));
  }, []);

  const layout = React.useMemo(() => {
    if (!data) {
      return { zoneNodes: [], deviceNodes: [], edges: [], bounds: { width: 640, height: 360 } };
    }
    return layoutNetworkTopology(data, {
      visibleNodeIds,
      selectedId,
      attackPathNodes: attackPath?.nodeIds ?? null,
      attackPathEdges: attackPath?.edgeIds ?? null,
      onSelect: handleSelectNode,
    });
  }, [data, visibleNodeIds, selectedId, attackPath, handleSelectNode]);

  const summary = data?.summary;
  const controlledHosts = React.useMemo(() => {
    return nodes
      .filter((n) => isControlledStatus(controlStatusOf(n)))
      .sort((a, b) => (a.hop_depth ?? 99) - (b.hop_depth ?? 99) || a.ip.localeCompare(b.ip));
  }, [nodes]);

  const selectedNode = React.useMemo(() => {
    if (selectedId && nodeById.has(selectedId)) return nodeById.get(selectedId) ?? null;
    return controlledHosts[0] ?? nodes.find((n) => !n.is_callback) ?? nodes[0] ?? null;
  }, [selectedId, nodeById, controlledHosts, nodes]);

  const availableOSFamilies = React.useMemo(() => {
    const s = new Set<TopologyOSFamily>();
    for (const n of nodes) {
      if (!n.is_callback && n.os_family) s.add(n.os_family);
    }
    return Array.from(s);
  }, [nodes]);

  const availableDeviceTypes = React.useMemo(() => {
    const s = new Set<TopologyDeviceType>();
    for (const n of nodes) {
      if (!n.is_callback && n.device_type) s.add(n.device_type);
    }
    return Array.from(s);
  }, [nodes]);

  const hasActiveFilters =
    query !== "" || statusFilter !== "all" || deviceFilter !== "all" || osFilter !== "all" || segmentFilter !== "all";

  const handleExportPng = async () => {
    try {
      await exportTopologyPng(layout, taskId, isDark);
      toast.success("已导出高清 PNG 拓扑图");
    } catch (e) {
      toast.error("导出 PNG 失败：" + (e as Error).message);
    }
  };

  return (
    <section aria-label="目标网络拓扑" className="flex flex-col gap-4">
      {/* KPI summary strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
        <Card className="py-3">
          <CardContent className="flex items-center justify-between px-4 py-0">
            <div>
              <p className="text-muted-foreground text-xs">已控制设备</p>
              <p className="mt-1 text-2xl font-bold tabular-nums text-emerald-600 dark:text-emerald-400">
                {summary?.controlled_hosts ?? controlledHosts.length}
              </p>
              <p className="text-muted-foreground mt-0.5 text-[11px] tabular-nums">
                会话 {summary?.controlled_sessions ?? 0} · RCE {summary?.controlled_rce ?? 0} · 凭据{" "}
                {summary?.controlled_creds ?? 0}
              </p>
            </div>
            <Terminal className="size-7 text-emerald-500/75" aria-hidden="true" />
          </CardContent>
        </Card>

        <Card className="py-3">
          <CardContent className="flex items-center justify-between px-4 py-0">
            <div>
              <p className="text-muted-foreground text-xs">目标主机 / 网段</p>
              <p className="mt-1 text-2xl font-bold tabular-nums">
                {summary?.total_hosts ?? nodes.filter((n) => !n.is_callback).length}
              </p>
              <p className="text-muted-foreground mt-0.5 text-[11px] tabular-nums">
                {summary?.segments ?? segments.length} 个网段分区
              </p>
            </div>
            <Server className="size-7 text-sky-500/75" aria-hidden="true" />
          </CardContent>
        </Card>

        <Card className="py-3">
          <CardContent className="flex items-center justify-between px-4 py-0">
            <div>
              <p className="text-muted-foreground text-xs">活跃隧道 / 跳板桥</p>
              <p className="mt-1 text-2xl font-bold tabular-nums">{summary?.alive_tunnels ?? 0}</p>
              <p className="text-muted-foreground mt-0.5 text-[11px] tabular-nums">
                {summary?.multi_nic_bridges ?? nodes.filter((n) => n.is_bridge).length} 台跨段桥接机
              </p>
            </div>
            <GitFork className="size-7 text-violet-500/75" aria-hidden="true" />
          </CardContent>
        </Card>

        <Card className="py-3">
          <CardContent className="flex items-center justify-between px-4 py-0">
            <div>
              <p className="text-muted-foreground text-xs">高价值靶标 / 域</p>
              <p className="mt-1 text-2xl font-bold tabular-nums text-amber-600 dark:text-amber-400">
                {summary?.crown_jewels ?? nodes.filter((n) => n.crown_jewel).length}
              </p>
              <p className="text-muted-foreground mt-0.5 truncate text-[11px]">
                {summary?.ad_domains?.length ? summary.ad_domains.join(", ") : "无显式 AD 域"}
              </p>
            </div>
            <Crown className="size-7 text-amber-500/75" aria-hidden="true" />
          </CardContent>
        </Card>

        <Card className="py-3">
          <CardContent className="flex items-center justify-between px-4 py-0">
            <div>
              <p className="text-muted-foreground text-xs">拦截 / 离线告警</p>
              <p className="mt-1 text-2xl font-bold tabular-nums text-rose-600 dark:text-rose-400">
                {summary?.blocked_nodes ??
                  nodes.filter((n) => n.health_flag === "blocked" || n.health_flag === "offline").length}
              </p>
              <p className="text-muted-foreground mt-0.5 flex items-center gap-1 text-[11px]">
                {isRunning && liveRefresh ? (
                  <>
                    <Activity className="size-3 animate-pulse text-emerald-500" aria-hidden="true" />每 4s 实时同步
                  </>
                ) : (
                  "静态视图"
                )}
              </p>
            </div>
            <ShieldAlert className="size-7 text-rose-500/70" aria-hidden="true" />
          </CardContent>
        </Card>
      </div>

      {/* Filter + Action toolbar */}
      <div className="bg-card flex flex-wrap items-center gap-2 rounded-xl border p-2.5">
        <div className="relative min-w-[200px] flex-1 sm:max-w-[260px]">
          <Search className="text-muted-foreground pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2" />
          <Input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="搜索 IP / 主机名 / 服务 / 手段…"
            aria-label="筛选网络拓扑主机"
            className="h-8 pl-8 text-xs"
          />
        </div>

        <Select value={statusFilter} onValueChange={setStatusFilter}>
          <SelectTrigger className="h-8 w-[124px] text-xs" aria-label="按控制状态筛选">
            <SelectValue placeholder="全部状态" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部状态</SelectItem>
            <SelectItem value="controlled">仅已控制设备</SelectItem>
            <SelectItem value="controlled_session">存活会话</SelectItem>
            <SelectItem value="controlled_rce">RCE 沦陷</SelectItem>
            <SelectItem value="controlled_cred">凭据已验证</SelectItem>
            <SelectItem value="discovered">已发现未控</SelectItem>
            <SelectItem value="unreachable">拦截 / 不可达</SelectItem>
          </SelectContent>
        </Select>

        <Select value={deviceFilter} onValueChange={setDeviceFilter}>
          <SelectTrigger className="h-8 w-[120px] text-xs" aria-label="按设备类型筛选">
            <SelectValue placeholder="设备类型" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部设备</SelectItem>
            {availableDeviceTypes.map((dt) => (
              <SelectItem key={dt} value={dt}>
                {deviceTypeLabel(dt)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={osFilter} onValueChange={setOsFilter}>
          <SelectTrigger className="h-8 w-[118px] text-xs" aria-label="按操作系统筛选">
            <SelectValue placeholder="操作系统" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部系统</SelectItem>
            {availableOSFamilies.map((fam) => (
              <SelectItem key={fam} value={fam}>
                {osFamilyLabel(fam)}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        <Select value={segmentFilter} onValueChange={setSegmentFilter}>
          <SelectTrigger className="h-8 w-[148px] text-xs" aria-label="按网段筛选">
            <SelectValue placeholder="全部网段" />
          </SelectTrigger>
          <SelectContent>
            <SelectItem value="all">全部网段</SelectItem>
            {segments.map((s) => (
              <SelectItem key={s.name} value={s.name}>
                {s.name}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>

        {hasActiveFilters && (
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="h-8 px-2 text-xs"
            onClick={() => {
              setQuery("");
              setStatusFilter("all");
              setDeviceFilter("all");
              setOsFilter("all");
              setSegmentFilter("all");
            }}
          >
            <X className="size-3.5" />
            重置筛选
          </Button>
        )}

        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <Button
            type="button"
            variant={focusAttackPath ? "default" : "outline"}
            size="sm"
            className="h-8 text-xs"
            onClick={() => setFocusAttackPath((v) => !v)}
            disabled={!selectedNode || selectedNode.is_callback}
            title="点击任意目标设备并开启此项，高亮从攻击机到该目标的完整穿透路径"
          >
            <Focus className="size-3.5" />
            {focusAttackPath ? "退出路径聚焦" : "攻击路径聚焦"}
          </Button>

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            onClick={() => setLayoutVersion((v) => v + 1)}
            disabled={nodes.length === 0}
          >
            <LayoutGrid className="size-3.5" />
            自动规整
          </Button>

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            onClick={handleExportPng}
            disabled={nodes.length === 0}
          >
            <Download className="size-3.5" />
            PNG
          </Button>

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            onClick={() => exportTopologySvg(layout, taskId, isDark)}
            disabled={nodes.length === 0}
          >
            SVG
          </Button>

          {isRunning && (
            <Button
              type="button"
              variant="outline"
              size="sm"
              className="h-8 text-xs"
              onClick={() => setLiveRefresh((v) => !v)}
            >
              {liveRefresh ? <Pause className="size-3.5" /> : <Play className="size-3.5" />}
              {liveRefresh ? "暂停" : "恢复"}
            </Button>
          )}

          <Button
            type="button"
            variant="outline"
            size="sm"
            className="h-8 text-xs"
            onClick={() => load(true)}
            disabled={loading}
          >
            <RefreshCw className={cn("size-3.5", loading && "animate-spin")} />
          </Button>
        </div>
      </div>

      {/* Attack path breadcrumb when active */}
      {focusAttackPath && attackPath && attackPath.orderedNodeIds.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 rounded-lg border border-amber-300 bg-amber-50/70 px-3 py-2 text-xs dark:border-amber-800 dark:bg-amber-950/30">
          <Route className="size-4 shrink-0 text-amber-600 dark:text-amber-400" aria-hidden="true" />
          <span className="font-medium text-amber-900 dark:text-amber-200">穿透路径回溯：</span>
          {attackPath.orderedNodeIds.map((nid, idx) => {
            const n = nodeById.get(nid);
            return (
              <React.Fragment key={nid}>
                {idx > 0 && <span className="text-amber-600">→</span>}
                <button
                  type="button"
                  onClick={() => setSelectedId(nid)}
                  className="bg-background/90 hover:bg-accent rounded border px-2 py-0.5 font-mono text-[11px] font-medium"
                >
                  {n ? (n.is_callback ? "攻击平台" : n.ip) : nid}
                  {n?.control_method && !n.is_callback ? ` (${n.control_method})` : ""}
                </button>
              </React.Fragment>
            );
          })}
        </div>
      )}

      {/* Main canvas + Inspector sidebar */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-[minmax(0,1fr)_370px]">
        <div className="bg-background relative h-[calc(100vh-320px)] min-h-[580px] overflow-hidden rounded-xl border">
          {error ? (
            <div className="flex h-full flex-col items-center justify-center gap-2 p-6 text-center">
              <p className="text-destructive text-sm font-medium">{error}</p>
              <Button variant="outline" size="sm" onClick={() => load(true)}>
                重试
              </Button>
            </div>
          ) : nodes.length === 0 ? (
            <div className="text-muted-foreground flex h-full flex-col items-center justify-center gap-2 p-6 text-center text-sm">
              <Network className="size-10 opacity-40" aria-hidden="true" />
              <p>{loading ? "正在加载目标网络拓扑…" : "当前任务暂未探测到内网主机或控制会话"}</p>
              <p className="max-w-md text-xs">
                当单兵通过资产登记、立足点会话或代理隧道发现目标主机后，这里会自动按网段分区实时绘制拓扑架构与控制手段。
              </p>
            </div>
          ) : (
            <ReactFlowProvider>
              <TopologyCanvasInner
                layout={layout}
                layoutVersion={layoutVersion}
                onClearSelection={() => setFocusAttackPath(false)}
              />
            </ReactFlowProvider>
          )}

          {/* Concise legend */}
          <div className="bg-card/90 pointer-events-none absolute top-3 left-3 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border px-2.5 py-1.5 text-[11px] shadow-xs backdrop-blur">
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2.5 rounded-full bg-emerald-500" />
              会话已控
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2.5 rounded-full bg-rose-500" />
              RCE 沦陷
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2.5 rounded-full bg-amber-500" />
              凭据已控
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2.5 rounded-full bg-sky-500" />
              已发现
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-4 bg-emerald-500" />
              活跃隧道
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="h-0.5 w-4 border-t-2 border-dashed border-orange-500" />
              横向穿透
            </span>
          </div>
        </div>

        {/* Right sidebar: Controlled hosts + Selected device details */}
        <aside className="flex min-w-0 flex-col gap-4">
          <Card className="min-w-0">
            <CardHeader className="flex flex-row items-center justify-between gap-2 border-b px-4 py-3">
              <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                <Terminal className="size-4 text-emerald-500" aria-hidden="true" />
                已控制设备 ({controlledHosts.length})
              </CardTitle>
              <span className="text-muted-foreground text-xs">按跳数排序</span>
            </CardHeader>
            <CardContent className="max-h-[250px] overflow-y-auto overscroll-contain p-3 [scrollbar-gutter:stable]">
              {controlledHosts.length === 0 ? (
                <p className="text-muted-foreground py-5 text-center text-xs">暂无已控制设备</p>
              ) : (
                <ul className="flex flex-col gap-2">
                  {controlledHosts.map((n) => {
                    const st = controlStatusOf(n);
                    const meta = controlMeta(st);
                    const lvl = levelLabel(n.control_level);
                    const active = selectedNode?.id === n.id;
                    return (
                      <li key={n.id}>
                        <button
                          type="button"
                          onClick={() => handleSelectNode(n.id)}
                          aria-pressed={active}
                          className={cn(
                            "hover:bg-accent/70 focus-visible:ring-ring flex w-full flex-col gap-1 rounded-lg border px-3 py-2 text-left transition-colors focus-visible:ring-2 focus-visible:outline-none",
                            active ? "border-sky-500 bg-accent/60" : "border-border/70 bg-card",
                          )}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="flex min-w-0 items-center gap-1.5 font-mono text-xs font-semibold">
                              <DeviceTypeIcon type={n.device_type} className="size-3.5 shrink-0" />
                              <span className="truncate">{n.ip}</span>
                              {n.crown_jewel && <Crown className="size-3 shrink-0 text-amber-500" aria-hidden="true" />}
                            </span>
                            <div className="flex shrink-0 items-center gap-1">
                              {n.hop_depth !== undefined && n.hop_depth > 0 && (
                                <Badge variant="outline" className="px-1.5 py-0 font-mono text-[10px]">
                                  Hop {n.hop_depth}
                                </Badge>
                              )}
                              <span className={cn("rounded border px-1.5 py-0 text-[10px] font-medium", meta.badgeCls)}>
                                {lvl || meta.shortTag}
                              </span>
                            </div>
                          </div>
                          <div className="text-muted-foreground flex items-center justify-between gap-2 text-[11px]">
                            <span className="truncate">{n.control_method || n.control_summary}</span>
                            {n.os_version && n.os_version !== "未识别系统" && (
                              <span className="shrink-0 font-mono text-[10px]">{n.os_version}</span>
                            )}
                          </div>
                        </button>
                      </li>
                    );
                  })}
                </ul>
              )}
            </CardContent>
          </Card>

          <Card className="min-w-0 flex-1">
            <CardHeader className="flex flex-row items-center justify-between gap-2 border-b px-4 py-3">
              <CardTitle className="flex items-center gap-2 text-sm font-semibold">
                <Crosshair className="size-4 text-sky-500" aria-hidden="true" />
                设备档案详情
              </CardTitle>
              {selectedNode && !selectedNode.is_callback && (
                <div className="flex items-center gap-2">
                  {onNavigateTab && (
                    <button
                      type="button"
                      onClick={() => onNavigateTab("findings")}
                      className="text-muted-foreground hover:text-foreground text-xs hover:underline"
                    >
                      查看发现
                    </button>
                  )}
                  <Link
                    href={`/intranet?task_id=${encodeURIComponent(taskId)}`}
                    className="text-primary inline-flex items-center gap-1 text-xs hover:underline"
                  >
                    内网控制台
                    <ExternalLink className="size-3" aria-hidden="true" />
                  </Link>
                </div>
              )}
            </CardHeader>
            <CardContent className="max-h-[390px] overflow-y-auto overscroll-contain p-4 [scrollbar-gutter:stable]">
              {!selectedNode ? (
                <p className="text-muted-foreground py-8 text-center text-xs">
                  点击左侧设备卡片或上方已控设备查看设备类型、操作系统、运行服务与控制手段详情。
                </p>
              ) : (
                <div className="flex flex-col gap-4 text-xs">
                  {/* Profile header */}
                  <div className="flex flex-col gap-2">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <div
                          className={cn(
                            "flex size-8 items-center justify-center rounded-lg",
                            controlMeta(controlStatusOf(selectedNode)).iconBgCls,
                          )}
                        >
                          <DeviceTypeIcon type={selectedNode.device_type} className="size-4" />
                        </div>
                        <div>
                          <div className="flex items-center gap-1.5">
                            <span className="font-mono text-sm font-semibold">{selectedNode.ip}</span>
                            {selectedNode.crown_jewel && (
                              <Badge
                                variant="outline"
                                className="border-amber-400 text-[10px] text-amber-600 dark:text-amber-300"
                              >
                                靶标
                              </Badge>
                            )}
                          </div>
                          <p className="text-muted-foreground text-[11px]">
                            {selectedNode.device_role || deviceTypeLabel(selectedNode.device_type)}
                            {selectedNode.hostname ? ` · ${selectedNode.hostname}` : ""}
                          </p>
                        </div>
                      </div>
                      <OsBadge family={selectedNode.os_family} version={selectedNode.os_version} />
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5">
                      <span
                        className={cn(
                          "rounded border px-1.5 py-0.5 text-[11px] font-medium",
                          controlMeta(controlStatusOf(selectedNode)).badgeCls,
                        )}
                      >
                        {controlMeta(controlStatusOf(selectedNode)).label}
                      </span>
                      {selectedNode.control_method && (
                        <Badge variant="outline" className="text-[10px]">
                          手段: {selectedNode.control_method}
                        </Badge>
                      )}
                      {selectedNode.control_level && (
                        <Badge variant="destructive" className="font-mono text-[10px]">
                          权限: {levelLabel(selectedNode.control_level)}
                        </Badge>
                      )}
                      {selectedNode.hop_depth !== undefined && (
                        <Badge variant="secondary" className="font-mono text-[10px]">
                          Hop {selectedNode.hop_depth}
                        </Badge>
                      )}
                    </div>

                    {selectedNode.nic_ips && selectedNode.nic_ips.length > 0 && (
                      <div className="rounded-md border border-cyan-200 bg-cyan-50/70 px-2.5 py-1.5 font-mono text-[11px] text-cyan-900 dark:border-cyan-900 dark:bg-cyan-950/40 dark:text-cyan-200">
                        多网卡 IP：{selectedNode.ip}, {selectedNode.nic_ips.join(", ")}
                        {selectedNode.extra_segments?.length ? ` · 桥接 ${selectedNode.extra_segments.join(", ")}` : ""}
                      </div>
                    )}

                    {selectedNode.health_flag && (
                      <div className="flex items-start gap-2 rounded-md border border-rose-200 bg-rose-50/80 px-2.5 py-1.5 text-[11px] text-rose-800 dark:border-rose-900 dark:bg-rose-950/40 dark:text-rose-200">
                        {selectedNode.health_flag === "offline" ? (
                          <WifiOff className="mt-0.5 size-3.5 shrink-0" />
                        ) : (
                          <ShieldAlert className="mt-0.5 size-3.5 shrink-0" />
                        )}
                        <div>
                          <span className="font-semibold">{healthFlagLabel(selectedNode.health_flag)}</span>
                          {selectedNode.health_note && <p className="mt-0.5 opacity-90">{selectedNode.health_note}</p>}
                        </div>
                      </div>
                    )}

                    {selectedNode.crown_jewel && selectedNode.crown_jewel_note && (
                      <div className="rounded-md border border-amber-200 bg-amber-50/80 px-2.5 py-1.5 text-[11px] text-amber-900 dark:border-amber-900 dark:bg-amber-950/40 dark:text-amber-200">
                        <span className="font-semibold">目标靶标关联：</span>
                        {selectedNode.crown_jewel_note}
                      </div>
                    )}
                  </div>

                  {/* Services */}
                  {selectedNode.services && selectedNode.services.length > 0 && (
                    <div>
                      <h3 className="text-muted-foreground mb-1.5 text-[11px] font-medium">
                        运行服务与端口 ({selectedNode.services.length})
                      </h3>
                      <div className="flex flex-wrap gap-1.5">
                        {selectedNode.services.map((svc, idx) => (
                          <Badge key={`${svc.port}-${idx}`} variant="outline" className="font-mono text-[11px]">
                            {svc.port}
                            {svc.service ? `/${svc.service}` : ""}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {/* Sessions */}
                  {selectedNode.sessions && selectedNode.sessions.length > 0 && (
                    <div>
                      <h3 className="text-muted-foreground mb-1.5 text-[11px] font-medium">
                        立足点会话 ({selectedNode.sessions.length})
                      </h3>
                      <ul className="flex flex-col gap-1.5">
                        {selectedNode.sessions.map((s) => (
                          <li key={String(s.id)} className="rounded border p-2">
                            <div className="flex items-center justify-between gap-2">
                              <span className="font-mono font-medium">
                                #{s.id} · {s.kind}
                                {s.username ? ` (${s.username})` : ""}
                              </span>
                              <Badge
                                variant={s.status === "alive" ? "default" : "secondary"}
                                className="shrink-0 text-[10px]"
                              >
                                {s.status}
                              </Badge>
                            </div>
                            <p className="text-muted-foreground mt-1 break-all font-mono text-[11px]">{s.url}</p>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Findings */}
                  {selectedNode.findings && selectedNode.findings.length > 0 && (
                    <div>
                      <h3 className="text-muted-foreground mb-1.5 text-[11px] font-medium">
                        漏洞与突破发现 ({selectedNode.findings.length})
                      </h3>
                      <ul className="flex flex-col gap-1.5">
                        {selectedNode.findings.map((f) => (
                          <li key={String(f.id)} className="rounded border p-2">
                            <div className="flex items-start justify-between gap-2">
                              <span className="font-medium leading-snug">{f.name}</span>
                              <StatusBadge domain="severity" value={f.severity} />
                            </div>
                            {f.route_key && (
                              <p className="text-muted-foreground mt-1 break-all font-mono text-[10px]">
                                {f.route_key}
                              </p>
                            )}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Facts */}
                  {selectedNode.facts && selectedNode.facts.length > 0 && (
                    <div>
                      <h3 className="text-muted-foreground mb-1.5 flex items-center gap-1 text-[11px] font-medium">
                        <FileText className="size-3" aria-hidden="true" />
                        已确认侦察事实 ({selectedNode.fact_count ?? selectedNode.facts.length})
                      </h3>
                      <ul className="flex flex-col gap-1">
                        {selectedNode.facts.map((fact) => (
                          <li
                            key={String(fact.id)}
                            className="bg-muted/40 rounded border px-2 py-1.5 text-[11px] leading-snug"
                          >
                            {fact.summary}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Credentials */}
                  {selectedNode.credentials && selectedNode.credentials.length > 0 && (
                    <div>
                      <h3 className="text-muted-foreground mb-1.5 flex items-center gap-1 text-[11px] font-medium">
                        <KeyRound className="size-3" aria-hidden="true" />
                        关联凭据元数据 ({selectedNode.credentials.length})
                      </h3>
                      <ul className="flex flex-col gap-1">
                        {selectedNode.credentials.map((c) => (
                          <li
                            key={String(c.id)}
                            className="flex items-center justify-between gap-2 rounded border px-2 py-1.5"
                          >
                            <span className="min-w-0 truncate font-mono text-[11px]">
                              {c.domain ? `${c.domain}\\` : ""}
                              {c.username || "(key/token)"} · {c.cred_type}
                            </span>
                            <Badge variant={c.verified ? "default" : "secondary"} className="shrink-0 text-[10px]">
                              {c.verified ? "已验证" : "未验证"}
                            </Badge>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Routes */}
                  {selectedNode.routes && selectedNode.routes.length > 0 && (
                    <div>
                      <h3 className="text-muted-foreground mb-1.5 flex items-center gap-1 text-[11px] font-medium">
                        <WifiOff className="size-3" aria-hidden="true" />
                        路由健康 ({selectedNode.routes.length})
                      </h3>
                      <ul className="flex flex-col gap-1">
                        {selectedNode.routes.map((r, i) => (
                          <li
                            key={`${r.route_key}-${i}`}
                            className="flex items-center justify-between gap-2 rounded border px-2 py-1 font-mono text-[11px]"
                          >
                            <span className="min-w-0 truncate">{r.route_key}</span>
                            <Badge
                              variant={r.status === "healthy" ? "secondary" : "destructive"}
                              className="shrink-0 text-[10px]"
                            >
                              {r.status}
                            </Badge>
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </aside>
      </div>
    </section>
  );
}
