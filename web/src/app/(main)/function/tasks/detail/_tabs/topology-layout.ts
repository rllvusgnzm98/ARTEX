"use client";

import type { Edge, Node } from "@xyflow/react";

import type { IntranetEdge, IntranetNode, IntranetSegment, IntranetTopology, TopologyDeviceType } from "@/lib/types";

import { controlStatusOf, ZONE_PALETTE } from "./topology-icons";

export const CARD_WIDTH = 260;
export const CARD_BASE_HEIGHT = 154;
export const CARD_NIC_EXTRA_HEIGHT = 28;
const COL_GAP = 28;
const ROW_GAP = 22;
const ZONE_PAD_X = 20;
const ZONE_PAD_BOTTOM = 20;
const ZONE_HEADER = 52;
const ZONE_GAP = 110;

export interface SubnetZoneData extends Record<string, unknown> {
  name: string;
  role: string;
  color: string;
  hostCount: number;
  controlledCount: number;
  adDomain?: string;
  isPlatform?: boolean;
  width: number;
  height: number;
}

export interface DeviceCardData extends Record<string, unknown> {
  node: IntranetNode;
  segmentColor: string;
  selected: boolean;
  dimmed: boolean;
  inAttackPath: boolean;
  onSelect: (id: string) => void;
}

export interface NetworkCableEdgeData extends Record<string, unknown> {
  edge: IntranetEdge;
  highlighted: boolean;
  dimmed: boolean;
}

export type SubnetZoneFlowNode = Node<SubnetZoneData, "subnetZone">;
export type DeviceCardFlowNode = Node<DeviceCardData, "deviceCard">;
export type TopologyFlowNode = SubnetZoneFlowNode | DeviceCardFlowNode;
export type TopologyFlowEdge = Edge<NetworkCableEdgeData, "networkCable">;

export interface LayoutResult {
  zoneNodes: SubnetZoneFlowNode[];
  deviceNodes: DeviceCardFlowNode[];
  edges: TopologyFlowEdge[];
  bounds: { width: number; height: number };
}

function deviceTypeSortWeight(t?: TopologyDeviceType): number {
  switch (t) {
    case "platform":
      return 0;
    case "router":
      return 1;
    case "dc":
      return 2;
    case "server":
      return 3;
    case "container":
      return 4;
    case "pc":
      return 5;
    case "mobile":
      return 6;
    case "iot":
      return 7;
    default:
      return 8;
  }
}

function controlSortWeight(n: IntranetNode): number {
  switch (controlStatusOf(n)) {
    case "platform":
      return 6;
    case "controlled_session":
      return 5;
    case "controlled_rce":
      return 4;
    case "controlled_cred":
      return 3;
    case "discovered":
      return 2;
    default:
      return 1;
  }
}

export function cardHeightForNode(n: IntranetNode): number {
  return n.nic_ips && n.nic_ips.length > 0 ? CARD_BASE_HEIGHT + CARD_NIC_EXTRA_HEIGHT : CARD_BASE_HEIGHT;
}

export function segmentColorFor(segments: IntranetSegment[], segmentName: string): string {
  const idx = segments.findIndex((s) => s.name === segmentName);
  if (idx < 0) return "#64748b";
  return ZONE_PALETTE[idx % ZONE_PALETTE.length];
}

export function layoutNetworkTopology(
  data: IntranetTopology,
  opts: {
    visibleNodeIds: Set<string>;
    selectedId: string | null;
    attackPathNodes: Set<string> | null;
    attackPathEdges: Set<string> | null;
    onSelect: (id: string) => void;
  },
): LayoutResult {
  const segments = data.segments ?? [];
  const allNodes = (data.nodes ?? []).filter((n) => opts.visibleNodeIds.has(n.id));
  const platformNode = allNodes.find((n) => n.is_callback || n.id === "platform");
  const hostNodes = allNodes.filter((n) => !n.is_callback && n.id !== "platform");

  // Group hosts by segment, preserving backend segment ordering (min_hop ASC).
  const segOrder: string[] = [];
  const segMetaMap = new Map<string, IntranetSegment>();
  for (const s of segments) {
    segMetaMap.set(s.name, s);
    segOrder.push(s.name);
  }
  const hostsBySeg = new Map<string, IntranetNode[]>();
  for (const n of hostNodes) {
    const key = n.segment || "未分类网段";
    if (!hostsBySeg.has(key)) {
      hostsBySeg.set(key, []);
      if (!segMetaMap.has(key)) {
        segOrder.push(key);
      }
    }
    hostsBySeg.get(key)?.push(n);
  }

  const zoneNodes: SubnetZoneFlowNode[] = [];
  const deviceNodes: DeviceCardFlowNode[] = [];

  type ZoneBox = {
    id: string;
    name: string;
    role: string;
    color: string;
    adDomain?: string;
    isPlatform?: boolean;
    nodes: IntranetNode[];
    cols: number;
    width: number;
    height: number;
    x: number;
    y: number;
  };

  const zones: ZoneBox[] = [];

  if (platformNode) {
    zones.push({
      id: "zone-platform",
      name: "攻击控制端",
      role: "C2 / 代理出口",
      color: "#6366f1",
      isPlatform: true,
      nodes: [platformNode],
      cols: 1,
      width: ZONE_PAD_X * 2 + CARD_WIDTH,
      height: ZONE_HEADER + cardHeightForNode(platformNode) + ZONE_PAD_BOTTOM,
      x: 0,
      y: 0,
    });
  }

  for (const segName of segOrder) {
    const list = hostsBySeg.get(segName);
    if (!list || list.length === 0) continue;

    list.sort((a, b) => {
      if (Boolean(a.is_bridge) !== Boolean(b.is_bridge)) return a.is_bridge ? -1 : 1;
      const cw = controlSortWeight(b) - controlSortWeight(a);
      if (cw !== 0) return cw;
      if (Boolean(a.crown_jewel) !== Boolean(b.crown_jewel)) return a.crown_jewel ? -1 : 1;
      const dw = deviceTypeSortWeight(a.device_type) - deviceTypeSortWeight(b.device_type);
      if (dw !== 0) return dw;
      return a.ip.localeCompare(b.ip);
    });

    const cols = list.length <= 4 ? 1 : list.length <= 10 ? 2 : 3;
    const rows = Math.ceil(list.length / cols);
    let contentHeight = 0;
    for (let r = 0; r < rows; r++) {
      let rowMaxH = CARD_BASE_HEIGHT;
      for (let c = 0; c < cols; c++) {
        const item = list[r * cols + c];
        if (item) rowMaxH = Math.max(rowMaxH, cardHeightForNode(item));
      }
      contentHeight += rowMaxH + (r < rows - 1 ? ROW_GAP : 0);
    }

    const meta = segMetaMap.get(segName);
    const width = ZONE_PAD_X * 2 + cols * CARD_WIDTH + Math.max(0, cols - 1) * COL_GAP;
    const height = ZONE_HEADER + contentHeight + ZONE_PAD_BOTTOM;
    zones.push({
      id: `zone-${segName}`,
      name: segName,
      role: meta?.role || (meta?.min_hop ? `Hop ${meta.min_hop} 网段` : "目标网段"),
      color: segmentColorFor(segments, segName),
      adDomain: meta?.ad_domain,
      nodes: list,
      cols,
      width,
      height,
      x: 0,
      y: 0,
    });
  }

  const maxZoneH = zones.reduce((acc, z) => Math.max(acc, z.height), 260);
  let cursorX = 32;
  const topMargin = 28;

  for (const z of zones) {
    z.x = cursorX;
    z.y = topMargin + Math.round((maxZoneH - z.height) / 2);
    cursorX += z.width + ZONE_GAP;

    const controlledCount = z.nodes.filter((n) => {
      const st = controlStatusOf(n);
      return st === "controlled_session" || st === "controlled_rce" || st === "controlled_cred";
    }).length;

    zoneNodes.push({
      id: z.id,
      type: "subnetZone",
      position: { x: z.x, y: z.y },
      selectable: false,
      draggable: false,
      connectable: false,
      focusable: false,
      zIndex: -10,
      style: { width: z.width, height: z.height, pointerEvents: "none" },
      data: {
        name: z.name,
        role: z.role,
        color: z.color,
        hostCount: z.nodes.length,
        controlledCount,
        adDomain: z.adDomain,
        isPlatform: z.isPlatform,
        width: z.width,
        height: z.height,
      },
    });

    const rows = Math.ceil(z.nodes.length / z.cols);
    let cursorY = z.y + ZONE_HEADER;
    for (let r = 0; r < rows; r++) {
      let rowMaxH = CARD_BASE_HEIGHT;
      for (let c = 0; c < z.cols; c++) {
        const item = z.nodes[r * z.cols + c];
        if (!item) continue;
        rowMaxH = Math.max(rowMaxH, cardHeightForNode(item));
        const inPath = opts.attackPathNodes ? opts.attackPathNodes.has(item.id) : false;
        const dimmed = Boolean(opts.attackPathNodes && !inPath);
        deviceNodes.push({
          id: item.id,
          type: "deviceCard",
          position: {
            x: z.x + ZONE_PAD_X + c * (CARD_WIDTH + COL_GAP),
            y: cursorY,
          },
          zIndex: 10,
          style: { width: CARD_WIDTH },
          data: {
            node: item,
            segmentColor: z.isPlatform ? "#6366f1" : z.color,
            selected: opts.selectedId === item.id,
            dimmed,
            inAttackPath: inPath,
            onSelect: opts.onSelect,
          },
        });
      }
      cursorY += rowMaxH + ROW_GAP;
    }
  }

  const edges: TopologyFlowEdge[] = (data.edges ?? [])
    .filter((e) => opts.visibleNodeIds.has(e.from) && opts.visibleNodeIds.has(e.to))
    .map((e) => {
      const eid = `${e.from}->${e.to}`;
      const highlighted = opts.attackPathEdges ? opts.attackPathEdges.has(eid) : false;
      const dimmed = Boolean(opts.attackPathEdges && !highlighted);
      return {
        id: `edge-${String(e.id)}-${e.from}-${e.to}`,
        source: e.from,
        target: e.to,
        type: "networkCable",
        zIndex: highlighted ? 12 : 4,
        data: {
          edge: e,
          highlighted,
          dimmed,
        },
      };
    });

  return {
    zoneNodes,
    deviceNodes,
    edges,
    bounds: {
      width: Math.max(640, cursorX - ZONE_GAP + 40),
      height: Math.max(360, maxZoneH + topMargin * 2),
    },
  };
}

function edgeWeight(kind: string): number {
  switch (kind) {
    case "socks":
    case "pivot":
    case "portfwd":
    case "lateral":
      return 1;
    case "direct":
      return 2;
    case "segment":
      return 4;
    default:
      return 3;
  }
}

export function computeAttackPath(
  targetId: string | null,
  rawEdges: IntranetEdge[],
): { nodeIds: Set<string>; edgeIds: Set<string>; orderedNodeIds: string[] } | null {
  if (!targetId) return null;
  if (targetId === "platform") {
    return { nodeIds: new Set(["platform"]), edgeIds: new Set(), orderedNodeIds: ["platform"] };
  }

  const adj = new Map<string, IntranetEdge[]>();
  for (const e of rawEdges) {
    const list = adj.get(e.from) ?? [];
    list.push(e);
    adj.set(e.from, list);
  }

  const dist = new Map<string, number>([["platform", 0]]);
  const prev = new Map<string, { from: string; edgeKey: string }>();
  const visited = new Set<string>();
  const queue: string[] = ["platform"];

  while (queue.length > 0) {
    queue.sort((a, b) => (dist.get(a) ?? Infinity) - (dist.get(b) ?? Infinity));
    const cur = queue.shift();
    if (!cur || visited.has(cur)) continue;
    visited.add(cur);
    if (cur === targetId) break;
    for (const e of adj.get(cur) ?? []) {
      const nextDist = (dist.get(cur) ?? Infinity) + edgeWeight(e.kind);
      if (nextDist < (dist.get(e.to) ?? Infinity)) {
        dist.set(e.to, nextDist);
        prev.set(e.to, { from: cur, edgeKey: `${e.from}->${e.to}` });
        queue.push(e.to);
      }
    }
  }

  if (!prev.has(targetId)) {
    return { nodeIds: new Set([targetId]), edgeIds: new Set(), orderedNodeIds: [targetId] };
  }

  const nodeIds = new Set<string>([targetId]);
  const edgeIds = new Set<string>();
  const ordered: string[] = [targetId];
  let cur = targetId;
  while (cur !== "platform") {
    const step = prev.get(cur);
    if (!step) break;
    edgeIds.add(step.edgeKey);
    nodeIds.add(step.from);
    ordered.push(step.from);
    cur = step.from;
  }
  ordered.reverse();
  return { nodeIds, edgeIds, orderedNodeIds: ordered };
}
