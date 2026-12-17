"use client";

import { controlMeta, controlStatusOf, deviceTypeLabel, levelLabel, osFamilyLabel } from "./topology-icons";
import { CARD_WIDTH, cardHeightForNode, type LayoutResult } from "./topology-layout";

function escXml(s: string): string {
  return s
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}

function edgeColor(kind: string, state: string, highlighted: boolean): string {
  if (highlighted) return "#f59e0b";
  if (state === "degraded" || state === "dead" || state === "stopped" || state === "error") return "#ef4444";
  if (state === "alive" && (kind === "socks" || kind === "pivot" || kind === "portfwd")) return "#10b981";
  if (kind === "lateral") return "#f97316";
  return "#64748b";
}

export function buildTopologyReportSvg(layout: LayoutResult, taskId: string, darkMode: boolean): string {
  const { zoneNodes, deviceNodes, edges, bounds } = layout;
  const bg = darkMode ? "#09090b" : "#f8fafc";
  const cardBg = darkMode ? "#18181b" : "#ffffff";
  const fg = darkMode ? "#f4f4f5" : "#0f172a";
  const muted = darkMode ? "#a1a1aa" : "#64748b";
  const border = darkMode ? "#27272a" : "#e2e8f0";
  const chipBg = darkMode ? "#27272a" : "#f1f5f9";

  const posMap = new Map<string, { x: number; y: number; h: number }>();
  for (const dn of deviceNodes) {
    posMap.set(dn.id, { x: dn.position.x, y: dn.position.y, h: cardHeightForNode(dn.data.node) });
  }

  const parts: string[] = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${bounds.width}" height="${bounds.height}" viewBox="0 0 ${bounds.width} ${bounds.height}" font-family="ui-sans-serif, system-ui, -apple-system, sans-serif">`,
    `<rect width="${bounds.width}" height="${bounds.height}" fill="${bg}" />`,
    `<text x="32" y="20" font-size="12" font-weight="600" fill="${muted}">ARTEX Task #${escXml(taskId)} · 网络拓扑导出</text>`,
  ];

  // Subnet zone frames
  for (const z of zoneNodes) {
    const { x, y } = z.position;
    const { width, height, color, name, role, controlledCount, hostCount, isPlatform, adDomain } = z.data;
    parts.push(
      `<g>`,
      `<rect x="${x}" y="${y}" width="${width}" height="${height}" rx="12" fill="${color}" fill-opacity="${darkMode ? "0.08" : "0.05"}" stroke="${color}" stroke-opacity="0.5" stroke-width="1.5" stroke-dasharray="6 4" />`,
      `<rect x="${x}" y="${y}" width="${width}" height="38" rx="10" fill="${color}" fill-opacity="${darkMode ? "0.18" : "0.10"}" />`,
      `<text x="${x + 14}" y="${y + 23}" font-size="12" font-weight="700" font-family="ui-monospace, monospace" fill="${fg}">${escXml(name)}</text>`,
      `<text x="${x + 14 + name.length * 7.5 + 12}" y="${y + 23}" font-size="10" fill="${muted}">${escXml(role)}${adDomain ? ` · AD: ${escXml(adDomain)}` : ""}</text>`,
    );
    if (!isPlatform) {
      parts.push(
        `<text x="${x + width - 14}" y="${y + 23}" text-anchor="end" font-size="10" font-family="ui-monospace, monospace" fill="${muted}">已控 ${controlledCount}/${hostCount}</text>`,
      );
    }
    parts.push(`</g>`);
  }

  // Orthogonal smoothstep-style cables
  for (const e of edges) {
    const src = posMap.get(e.source);
    const dst = posMap.get(e.target);
    const ed = e.data?.edge;
    if (!src || !dst || !ed) continue;
    const x1 = src.x + CARD_WIDTH;
    const y1 = src.y + src.h / 2;
    const x2 = dst.x;
    const y2 = dst.y + dst.h / 2;
    const stroke = edgeColor(ed.kind, ed.state, Boolean(e.data?.highlighted));
    const dashed =
      ed.kind === "lateral" || ed.kind === "segment" || ed.state === "degraded" ? 'stroke-dasharray="6 4"' : "";
    let d: string;
    let labelX: number;
    const labelY = Math.round((y1 + y2) / 2);
    if (x2 >= x1 + 16) {
      const midX = Math.round((x1 + x2) / 2);
      d = `M ${x1} ${y1} L ${midX} ${y1} L ${midX} ${y2} L ${x2} ${y2}`;
      labelX = midX;
    } else {
      // Same-column or backward edge: route around the right gutter so cables do not cut through cards.
      const elbowX = Math.max(src.x, dst.x) + CARD_WIDTH + 22;
      const entryX = dst.x + CARD_WIDTH;
      d = `M ${x1} ${y1} L ${elbowX} ${y1} L ${elbowX} ${y2} L ${entryX} ${y2}`;
      labelX = elbowX;
    }
    parts.push(
      `<path d="${d}" fill="none" stroke="${stroke}" stroke-width="${e.data?.highlighted ? 2.6 : 1.8}" ${dashed} />`,
    );
    const label = ed.label || ed.protocol || "";
    if (label) {
      const pillW = Math.min(180, Math.max(48, label.length * 6.8 + 16));
      parts.push(
        `<rect x="${labelX - pillW / 2}" y="${labelY - 10}" width="${pillW}" height="18" rx="9" fill="${cardBg}" stroke="${border}" />`,
        `<text x="${labelX}" y="${labelY + 3}" text-anchor="middle" font-size="9.5" font-family="ui-monospace, monospace" fill="${fg}">${escXml(label)}</text>`,
      );
    }
  }

  // Device cards
  for (const dn of deviceNodes) {
    const n = dn.data.node;
    const { x, y } = dn.position;
    const h = cardHeightForNode(n);
    const status = controlStatusOf(n);
    const meta = controlMeta(status);
    const lvl = levelLabel(n.control_level);
    const osText = n.os_version && n.os_version !== "未识别系统" ? n.os_version : osFamilyLabel(n.os_family);
    const roleText = n.device_role || deviceTypeLabel(n.device_type);
    const svcText =
      (n.services ?? [])
        .slice(0, 3)
        .map((s) => `${s.port}${s.service ? ` ${s.service}` : ""}`)
        .join(" · ") || (n.is_callback ? "C2 / 代理出口" : "无开放端口记录");

    parts.push(
      `<g>`,
      `<rect x="${x}" y="${y}" width="${CARD_WIDTH}" height="${h}" rx="10" fill="${cardBg}" stroke="${border}" stroke-width="1.2" />`,
      `<rect x="${x}" y="${y}" width="${CARD_WIDTH}" height="4" rx="2" fill="${status === "discovered" ? dn.data.segmentColor : meta.accentColor}" />`,
      `<text x="${x + 12}" y="${y + 24}" font-size="12" font-weight="700" font-family="ui-monospace, monospace" fill="${fg}">${escXml(n.ip)}</text>`,
      `<rect x="${x + CARD_WIDTH - 96}" y="${y + 11}" width="84" height="17" rx="4" fill="${chipBg}" />`,
      `<text x="${x + CARD_WIDTH - 54}" y="${y + 23}" text-anchor="middle" font-size="9.5" fill="${fg}">${escXml(osText.slice(0, 14))}</text>`,
      `<text x="${x + 12}" y="${y + 42}" font-size="10" fill="${muted}">${escXml((n.hostname ? `${n.hostname} · ${roleText}` : roleText).slice(0, 34))}</text>`,
    );

    let yCursor = y + 60;
    if (n.nic_ips && n.nic_ips.length > 0) {
      parts.push(
        `<text x="${x + 12}" y="${yCursor}" font-size="9.5" font-family="ui-monospace, monospace" fill="#0ea5e9">双网卡: ${escXml(n.nic_ips.join(", ").slice(0, 34))}</text>`,
      );
      yCursor += 22;
    }

    parts.push(
      `<text x="${x + 12}" y="${yCursor + 6}" font-size="10" font-family="ui-monospace, monospace" fill="${fg}">${escXml(svcText.slice(0, 36))}</text>`,
      `<line x1="${x}" y1="${y + h - 30}" x2="${x + CARD_WIDTH}" y2="${y + h - 30}" stroke="${border}" />`,
      `<text x="${x + 12}" y="${y + h - 11}" font-size="10" font-weight="600" fill="${meta.accentColor}">${escXml((n.control_method || meta.label).slice(0, 22))}</text>`,
    );
    if (lvl) {
      parts.push(
        `<text x="${x + CARD_WIDTH - 12}" y="${y + h - 11}" text-anchor="end" font-size="9.5" font-weight="700" font-family="ui-monospace, monospace" fill="${fg}">${escXml(lvl)}</text>`,
      );
    }
    parts.push(`</g>`);
  }

  parts.push(`</svg>`);
  return parts.join("\n");
}

export function exportTopologySvg(layout: LayoutResult, taskId: string, darkMode: boolean): void {
  const svg = buildTopologyReportSvg(layout, taskId, darkMode);
  const blob = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `artex-topology-task-${taskId || "all"}.svg`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export async function exportTopologyPng(layout: LayoutResult, taskId: string, darkMode: boolean): Promise<void> {
  const svg = buildTopologyReportSvg(layout, taskId, darkMode);
  const blob = new Blob([svg], { type: "image/svg+xml;charset=utf-8" });
  const url = URL.createObjectURL(blob);
  try {
    const img = new Image();
    await new Promise<void>((resolve, reject) => {
      img.onload = () => resolve();
      img.onerror = () => reject(new Error("SVG 渲染失败"));
      img.src = url;
    });
    const scale = 2;
    const canvas = document.createElement("canvas");
    canvas.width = layout.bounds.width * scale;
    canvas.height = layout.bounds.height * scale;
    const ctx = canvas.getContext("2d");
    if (!ctx) throw new Error("Canvas 初始化失败");
    ctx.scale(scale, scale);
    ctx.drawImage(img, 0, 0);
    const pngBlob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
    if (!pngBlob) throw new Error("PNG 编码失败");
    const pngUrl = URL.createObjectURL(pngBlob);
    const a = document.createElement("a");
    a.href = pngUrl;
    a.download = `artex-topology-task-${taskId || "all"}.png`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(pngUrl), 1000);
  } finally {
    URL.revokeObjectURL(url);
  }
}
