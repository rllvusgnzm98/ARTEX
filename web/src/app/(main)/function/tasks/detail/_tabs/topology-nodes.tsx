"use client";

import * as React from "react";

import {
  BaseEdge,
  EdgeLabelRenderer,
  type EdgeProps,
  type EdgeTypes,
  getSmoothStepPath,
  Handle,
  type NodeProps,
  type NodeTypes,
  Position,
} from "@xyflow/react";
import { AlertTriangle, Crown, Network, ShieldAlert, WifiOff } from "lucide-react";

import { Badge } from "@/components/ui/badge";
import { cn } from "@/lib/utils";

import {
  controlMeta,
  controlStatusOf,
  DeviceTypeIcon,
  deviceTypeLabel,
  healthFlagLabel,
  isHighRiskPort,
  levelLabel,
  OsBadge,
} from "./topology-icons";
import type { DeviceCardFlowNode, SubnetZoneFlowNode, TopologyFlowEdge } from "./topology-layout";

export const SubnetZoneNode = React.memo(function SubnetZoneNode({ data }: NodeProps<SubnetZoneFlowNode>) {
  return (
    <div
      className="pointer-events-none relative h-full w-full rounded-xl border-2 border-dashed bg-card/35 backdrop-blur-[1px] dark:bg-card/25"
      style={{
        borderColor: `color-mix(in oklab, ${data.color} 45%, transparent)`,
        backgroundColor: `color-mix(in oklab, ${data.color} 4%, transparent)`,
      }}
    >
      <div
        className="flex items-center justify-between gap-2 rounded-t-[10px] border-b px-3.5 py-2"
        style={{
          borderColor: `color-mix(in oklab, ${data.color} 25%, transparent)`,
          backgroundColor: `color-mix(in oklab, ${data.color} 10%, transparent)`,
        }}
      >
        <div className="flex min-w-0 items-center gap-2">
          <span className="size-2.5 shrink-0 rounded-sm" style={{ backgroundColor: data.color }} />
          <span className="text-foreground truncate font-mono text-xs font-semibold">{data.name}</span>
          <span className="bg-background/80 text-muted-foreground shrink-0 rounded border px-1.5 py-0.5 text-[10px] font-medium">
            {data.role}
          </span>
          {data.adDomain && (
            <span className="shrink-0 rounded border border-violet-300 bg-violet-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-violet-700 dark:border-violet-800 dark:bg-violet-950/60 dark:text-violet-300">
              AD: {data.adDomain}
            </span>
          )}
        </div>
        {!data.isPlatform && (
          <span className="text-muted-foreground shrink-0 font-mono text-[10px] tabular-nums">
            已控 {data.controlledCount}/{data.hostCount}
          </span>
        )}
      </div>
    </div>
  );
});

export const DeviceCardNode = React.memo(function DeviceCardNode({ data }: NodeProps<DeviceCardFlowNode>) {
  const { node, segmentColor, selected, dimmed, inAttackPath, onSelect } = data;
  const status = controlStatusOf(node);
  const meta = controlMeta(status);
  const lvl = levelLabel(node.control_level);
  const services = node.services ?? [];
  const topServices = services.slice(0, 4);
  const extraServicesCount = Math.max(0, services.length - topServices.length);
  const nicIPs = node.nic_ips ?? [];
  const healthText = healthFlagLabel(node.health_flag);
  const roleDisplay = node.device_role || deviceTypeLabel(node.device_type);

  const handleActivate = (e: React.SyntheticEvent) => {
    e.stopPropagation();
    onSelect(node.id);
  };

  let borderStateCls = "border-border hover:border-foreground/30 hover:shadow";
  if (selected) {
    borderStateCls = "border-sky-500 ring-2 ring-sky-500/35 shadow-md";
  } else if (inAttackPath) {
    borderStateCls = "border-amber-500 ring-2 ring-amber-500/30 shadow-md";
  }

  return (
    <div className="relative w-[260px]">
      {/* Target / Source network cable handles */}
      <Handle type="target" position={Position.Left} className="!size-2.5 !border-2 !border-background !bg-slate-400" />
      <Handle
        type="source"
        position={Position.Right}
        className="!size-2.5 !border-2 !border-background !bg-slate-400"
      />
      <button
        type="button"
        aria-pressed={selected}
        aria-label={`${node.ip} ${node.hostname ?? ""} ${roleDisplay} ${meta.label}`}
        onClick={handleActivate}
        className={cn(
          "bg-card text-card-foreground group relative flex w-full cursor-pointer flex-col overflow-hidden rounded-xl border text-left shadow-sm transition-all focus-visible:ring-2 focus-visible:ring-sky-500 focus-visible:outline-none",
          node.health_flag === "offline" && "border-dashed",
          borderStateCls,
          dimmed && "opacity-25 saturate-50",
        )}
      >
        {/* Top colored status strip */}
        <div
          className="h-1 w-full"
          style={{ backgroundColor: status === "discovered" ? segmentColor : meta.accentColor }}
        />

        {/* Header: Device icon + IP / Hostname + OS badge */}
        <div className="flex items-start justify-between gap-2 px-3 pt-2.5 pb-1.5">
          <div className="flex min-w-0 items-center gap-2">
            <div className={cn("relative flex size-8 shrink-0 items-center justify-center rounded-lg", meta.iconBgCls)}>
              <DeviceTypeIcon type={node.device_type} className="size-4" />
              {node.alive_sessions > 0 && (
                <span
                  className="absolute -top-0.5 -right-0.5 size-2.5 rounded-full border-2 border-card bg-emerald-500"
                  title={`存活会话 ${node.alive_sessions}`}
                />
              )}
            </div>
            <div className="min-w-0">
              <div className="flex items-center gap-1">
                <span className="truncate font-mono text-xs font-semibold tracking-tight">{node.ip}</span>
                {node.crown_jewel && <Crown className="size-3.5 shrink-0 text-amber-500" aria-label="高价值靶标" />}
              </div>
              <p className="text-muted-foreground truncate text-[10px]">
                {node.hostname ? `${node.hostname} · ${roleDisplay}` : roleDisplay}
              </p>
            </div>
          </div>

          <OsBadge family={node.os_family} version={node.os_version} className="shrink-0" />
        </div>

        {/* Optional Multi-NIC bridge & AD role strip */}
        {(nicIPs.length > 0 || node.ad_domain) && (
          <div className="flex flex-wrap items-center gap-1 px-3 pb-1.5">
            {nicIPs.length > 0 && (
              <span className="inline-flex items-center gap-1 rounded border border-cyan-300 bg-cyan-50 px-1.5 py-0.5 font-mono text-[10px] font-medium text-cyan-800 dark:border-cyan-800 dark:bg-cyan-950/60 dark:text-cyan-300">
                <Network className="size-2.5" aria-hidden="true" />
                双网卡 +{nicIPs.join(", ")}
              </span>
            )}
            {node.ad_domain && (
              <span className="rounded border border-violet-300 bg-violet-50 px-1.5 py-0.5 font-mono text-[10px] text-violet-700 dark:border-violet-800 dark:bg-violet-950/60 dark:text-violet-300">
                {node.ad_role === "dc" ? `DC · ${node.ad_domain}` : node.ad_domain}
              </span>
            )}
          </div>
        )}

        {/* Main running services */}
        <div className="flex min-h-[26px] flex-wrap items-center gap-1 px-3 pb-2">
          {topServices.length === 0 ? (
            <span className="text-muted-foreground text-[10px]">
              {status === "platform" ? "多跳代理 / 回连调度" : "未记录开放端口"}
            </span>
          ) : (
            <>
              {topServices.map((svc, idx) => (
                <span
                  key={`${svc.port}-${idx}`}
                  className={cn(
                    "rounded border px-1.5 py-0.5 font-mono text-[10px] leading-none",
                    isHighRiskPort(svc.port)
                      ? "border-amber-300/80 bg-amber-50/80 text-amber-900 dark:border-amber-800/70 dark:bg-amber-950/40 dark:text-amber-200"
                      : "border-border/80 bg-muted/50 text-foreground/80",
                  )}
                >
                  {svc.port}
                  {svc.service ? ` ${svc.service}` : ""}
                </span>
              ))}
              {extraServicesCount > 0 && (
                <span className="text-muted-foreground font-mono text-[10px]">+{extraServicesCount}</span>
              )}
            </>
          )}
        </div>

        {/* Control Method & Privilege footer bar */}
        <div
          className={cn(
            "mt-auto flex items-center justify-between gap-1.5 border-t px-3 py-1.5 text-[10px]",
            meta.footerCls,
          )}
        >
          <div className="flex min-w-0 items-center gap-1 font-medium">
            {node.health_flag === "offline" && <WifiOff className="size-3 shrink-0" aria-hidden="true" />}
            {node.health_flag === "blocked" && (
              <ShieldAlert className="size-3 shrink-0 text-rose-500" aria-hidden="true" />
            )}
            {node.health_flag === "degraded" && (
              <AlertTriangle className="size-3 shrink-0 text-amber-500" aria-hidden="true" />
            )}
            <span className="truncate" title={node.control_method || meta.label}>
              {node.control_method || meta.label}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-1">
            {healthText && status === "discovered" && (
              <Badge
                variant="outline"
                className="h-4 border-amber-400 px-1 py-0 text-[9px] text-amber-700 dark:text-amber-300"
              >
                {healthText}
              </Badge>
            )}
            {lvl && (
              <span className="bg-background/90 text-foreground rounded border px-1.5 py-0 font-mono text-[9px] font-semibold">
                {lvl}
              </span>
            )}
            {!lvl && node.findings_count && node.findings_count > 0 ? (
              <span className="font-mono text-[9px] font-semibold">漏洞 {node.findings_count}</span>
            ) : null}
          </div>
        </div>
      </button>
    </div>
  );
});

export const NetworkCableEdge = React.memo(function NetworkCableEdge({
  id,
  sourceX,
  sourceY,
  targetX,
  targetY,
  sourcePosition,
  targetPosition,
  data,
}: EdgeProps<TopologyFlowEdge>) {
  const [edgePath, labelX, labelY] = getSmoothStepPath({
    sourceX,
    sourceY,
    targetX,
    targetY,
    sourcePosition,
    targetPosition,
    borderRadius: 12,
    offset: 24,
  });

  const edge = data?.edge;
  const highlighted = Boolean(data?.highlighted);
  const dimmed = Boolean(data?.dimmed);
  const isAliveTunnel =
    edge?.state === "alive" && (edge.kind === "socks" || edge.kind === "pivot" || edge.kind === "portfwd");
  const isLateral = edge?.kind === "lateral";
  const isBroken =
    edge?.state === "degraded" || edge?.state === "dead" || edge?.state === "stopped" || edge?.state === "error";

  let stroke = "#94a3b8";
  let strokeWidth = 1.6;
  let strokeDasharray: string | undefined;

  if (isBroken) {
    stroke = "#ef4444";
    strokeWidth = 2;
    strokeDasharray = "5 4";
  } else if (isAliveTunnel) {
    stroke = "#10b981";
    strokeWidth = 2.4;
  } else if (isLateral) {
    stroke = "#f97316";
    strokeWidth = 2.1;
    strokeDasharray = "6 4";
  } else if (edge?.kind === "segment") {
    stroke = "#64748b";
    strokeWidth = 1.25;
    strokeDasharray = "3 4";
  }

  if (highlighted) {
    stroke = "#f59e0b";
    strokeWidth = 3;
  }

  const badgeText = edge?.label || edge?.protocol || "";

  let edgeOpacity = 0.92;
  if (dimmed) {
    edgeOpacity = 0.16;
  } else if (isBroken) {
    edgeOpacity = 0.85;
  }

  let labelBadgeCls = "border-border/80 bg-card/92 text-muted-foreground";
  if (highlighted) {
    labelBadgeCls =
      "border-amber-400 bg-amber-50/95 text-amber-900 dark:border-amber-600 dark:bg-amber-950/90 dark:text-amber-200";
  } else if (isBroken) {
    labelBadgeCls =
      "border-rose-300 bg-rose-50/95 text-rose-700 dark:border-rose-800 dark:bg-rose-950/90 dark:text-rose-200";
  } else if (isAliveTunnel) {
    labelBadgeCls =
      "border-emerald-300 bg-emerald-50/95 text-emerald-800 dark:border-emerald-800 dark:bg-emerald-950/90 dark:text-emerald-200";
  }

  return (
    <>
      <BaseEdge
        id={id}
        path={edgePath}
        className={cn(isAliveTunnel && !isBroken && "topo-edge-animated")}
        style={{
          stroke,
          strokeWidth,
          strokeDasharray,
          opacity: edgeOpacity,
        }}
      />
      {badgeText && !dimmed && (
        <EdgeLabelRenderer>
          <div
            style={{
              position: "absolute",
              transform: `translate(-50%, -50%) translate(${labelX}px,${labelY}px)`,
              pointerEvents: "none",
            }}
            className={cn(
              "rounded-full border px-1.5 py-0.5 font-mono text-[10px] leading-none shadow-xs backdrop-blur-xs",
              labelBadgeCls,
            )}
          >
            {edge?.protocol && !badgeText.includes(edge.protocol) ? `${edge.protocol} · ${badgeText}` : badgeText}
          </div>
        </EdgeLabelRenderer>
      )}
    </>
  );
});

export const TOPO_NODE_TYPES: NodeTypes = {
  subnetZone: SubnetZoneNode,
  deviceCard: DeviceCardNode,
};

export const TOPO_EDGE_TYPES: EdgeTypes = {
  networkCable: NetworkCableEdge,
};
