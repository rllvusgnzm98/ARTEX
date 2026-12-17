"use client";

import { Box, Cpu, Globe, HelpCircle, Landmark, Monitor, Radar, Router, Server, Smartphone } from "lucide-react";
import {
  siAlpinelinux,
  siAndroid,
  siApple,
  siCentos,
  siCisco,
  siDebian,
  siDocker,
  siFreebsd,
  siIos,
  siKalilinux,
  siLinux,
  siMikrotik,
  siOpenwrt,
  siRedhat,
  siUbuntu,
} from "simple-icons";

import type {
  IntranetNode,
  TopologyControlStatus,
  TopologyDeviceType,
  TopologyHealthFlag,
  TopologyOSFamily,
} from "@/lib/types";
import { cn } from "@/lib/utils";

export const ZONE_PALETTE = ["#3b82f6", "#0ea5e9", "#8b5cf6", "#06b6d4", "#6366f1", "#14b8a6", "#f97316", "#ec4899"];

const SIMPLE_OS_MAP: Record<string, { path: string; color: string; label: string }> = {
  ubuntu: { path: siUbuntu.path, color: "#E95420", label: "Ubuntu" },
  centos: { path: siCentos.path, color: "#932279", label: "CentOS" },
  debian: { path: siDebian.path, color: "#A81D33", label: "Debian" },
  alpine: { path: siAlpinelinux.path, color: "#0D597F", label: "Alpine" },
  kali: { path: siKalilinux.path, color: "#557C94", label: "Kali" },
  redhat: { path: siRedhat.path, color: "#EE0000", label: "RHEL" },
  linux: { path: siLinux.path, color: "#64748b", label: "Linux" },
  macos: { path: siApple.path, color: "#71717a", label: "macOS" },
  android: { path: siAndroid.path, color: "#3DDC84", label: "Android" },
  ios: { path: siIos.path, color: "#64748b", label: "iOS" },
  freebsd: { path: siFreebsd.path, color: "#AB2B28", label: "FreeBSD" },
  docker: { path: siDocker.path, color: "#2496ED", label: "Docker" },
  openwrt: { path: siOpenwrt.path, color: "#00B5E2", label: "OpenWrt" },
  cisco: { path: siCisco.path, color: "#1BA0D7", label: "Cisco" },
  mikrotik: { path: siMikrotik.path, color: "#293239", label: "RouterOS" },
};

export function deviceTypeLabel(t?: TopologyDeviceType): string {
  switch (t) {
    case "platform":
      return "控制平台";
    case "router":
      return "路由/网关";
    case "dc":
      return "域控制器";
    case "server":
      return "服务器";
    case "container":
      return "容器节点";
    case "pc":
      return "PC / 工作站";
    case "mobile":
      return "移动终端";
    case "iot":
      return "IoT 终端";
    default:
      return "未知设备";
  }
}

export function DeviceTypeIcon({ type, className }: { type?: TopologyDeviceType; className?: string }) {
  switch (type) {
    case "platform":
      return <Radar className={className} aria-hidden="true" />;
    case "router":
      return <Router className={className} aria-hidden="true" />;
    case "dc":
      return <Landmark className={className} aria-hidden="true" />;
    case "container":
      return <Box className={className} aria-hidden="true" />;
    case "pc":
      return <Monitor className={className} aria-hidden="true" />;
    case "mobile":
      return <Smartphone className={className} aria-hidden="true" />;
    case "iot":
      return <Cpu className={className} aria-hidden="true" />;
    case "server":
      return <Server className={className} aria-hidden="true" />;
    default:
      return <HelpCircle className={className} aria-hidden="true" />;
  }
}

export function osFamilyLabel(family?: TopologyOSFamily): string {
  if (!family || family === "unknown") return "未知系统";
  if (family === "windows") return "Windows";
  if (family === "network_os") return "网络设备OS";
  return SIMPLE_OS_MAP[family]?.label ?? family;
}

export function OsIcon({ family, className = "size-3.5" }: { family?: TopologyOSFamily; className?: string }) {
  if (family === "windows") {
    return (
      <svg
        viewBox="0 0 24 24"
        className={cn(className, "shrink-0 text-sky-500")}
        fill="currentColor"
        aria-hidden="true"
      >
        <path d="M3 4.5 11.2 3.3v8.1H3V4.5Zm9.3-1.4L21 1.8v9.6h-8.7V3.1ZM3 12.6h8.2v8.1L3 19.5v-6.9Zm9.3 0H21v9.6l-8.7-1.3v-8.3Z" />
      </svg>
    );
  }
  if (family === "network_os") {
    return <Globe className={cn(className, "shrink-0 text-cyan-500")} aria-hidden="true" />;
  }
  const icon = family ? SIMPLE_OS_MAP[family] : undefined;
  if (!icon) {
    return <HelpCircle className={cn(className, "text-muted-foreground shrink-0")} aria-hidden="true" />;
  }
  return (
    <svg viewBox="0 0 24 24" className={cn(className, "shrink-0")} fill={icon.color} aria-hidden="true">
      <path d={icon.path} />
    </svg>
  );
}

export function OsBadge({
  family,
  version,
  className,
}: {
  family?: TopologyOSFamily;
  version?: string;
  className?: string;
}) {
  const label = version && version !== "未识别系统" ? version : osFamilyLabel(family);
  return (
    <span
      className={cn(
        "bg-muted/70 text-foreground/85 border-border/80 inline-flex max-w-[126px] items-center gap-1 rounded border px-1.5 py-0.5 text-[10px] font-medium",
        className,
      )}
      title={label}
    >
      <OsIcon family={family} className="size-3" />
      <span className="truncate">{label}</span>
    </span>
  );
}

export function controlStatusOf(n: IntranetNode): TopologyControlStatus {
  if (n.control_status) return n.control_status;
  if (n.is_callback || n.id === "platform") return "platform";
  if (n.alive_sessions > 0) return "controlled_session";
  return "discovered";
}

export function isControlledStatus(s: TopologyControlStatus): boolean {
  return s === "controlled_session" || s === "controlled_rce" || s === "controlled_cred";
}

export function controlMeta(status: TopologyControlStatus): {
  label: string;
  shortTag: string;
  accentColor: string;
  badgeCls: string;
  footerCls: string;
  iconBgCls: string;
} {
  switch (status) {
    case "platform":
      return {
        label: "控制平台",
        shortTag: "平台",
        accentColor: "#6366f1",
        badgeCls:
          "border-indigo-300 bg-indigo-50 text-indigo-700 dark:border-indigo-800 dark:bg-indigo-950/60 dark:text-indigo-300",
        footerCls:
          "bg-indigo-50/90 text-indigo-800 border-indigo-200 dark:bg-indigo-950/50 dark:text-indigo-200 dark:border-indigo-900/70",
        iconBgCls: "bg-indigo-500/12 text-indigo-600 dark:text-indigo-400",
      };
    case "controlled_session":
      return {
        label: "存活会话控制",
        shortTag: "会话已控",
        accentColor: "#10b981",
        badgeCls:
          "border-emerald-300 bg-emerald-50 text-emerald-700 dark:border-emerald-800 dark:bg-emerald-950/60 dark:text-emerald-300",
        footerCls:
          "bg-emerald-50/90 text-emerald-800 border-emerald-200 dark:bg-emerald-950/55 dark:text-emerald-200 dark:border-emerald-900/70",
        iconBgCls: "bg-emerald-500/12 text-emerald-600 dark:text-emerald-400",
      };
    case "controlled_rce":
      return {
        label: "RCE / 权限沦陷",
        shortTag: "RCE 已控",
        accentColor: "#ef4444",
        badgeCls:
          "border-rose-300 bg-rose-50 text-rose-700 dark:border-rose-800 dark:bg-rose-950/60 dark:text-rose-300",
        footerCls:
          "bg-rose-50/90 text-rose-800 border-rose-200 dark:bg-rose-950/55 dark:text-rose-200 dark:border-rose-900/70",
        iconBgCls: "bg-rose-500/12 text-rose-600 dark:text-rose-400",
      };
    case "controlled_cred":
      return {
        label: "凭据已验证",
        shortTag: "凭据已控",
        accentColor: "#f59e0b",
        badgeCls:
          "border-amber-300 bg-amber-50 text-amber-800 dark:border-amber-800 dark:bg-amber-950/60 dark:text-amber-300",
        footerCls:
          "bg-amber-50/90 text-amber-900 border-amber-200 dark:bg-amber-950/55 dark:text-amber-200 dark:border-amber-900/70",
        iconBgCls: "bg-amber-500/12 text-amber-600 dark:text-amber-400",
      };
    case "unreachable":
      return {
        label: "不可达 / 拦截",
        shortTag: "受阻",
        accentColor: "#71717a",
        badgeCls: "border-zinc-300 bg-zinc-100 text-zinc-700 dark:border-zinc-700 dark:bg-zinc-900 dark:text-zinc-300",
        footerCls: "bg-zinc-100 text-zinc-700 border-zinc-200 dark:bg-zinc-900 dark:text-zinc-300 dark:border-zinc-800",
        iconBgCls: "bg-zinc-500/12 text-zinc-500 dark:text-zinc-400",
      };
    default:
      return {
        label: "已发现主机",
        shortTag: "已发现",
        accentColor: "#0ea5e9",
        badgeCls: "border-sky-300 bg-sky-50 text-sky-700 dark:border-sky-800 dark:bg-sky-950/50 dark:text-sky-300",
        footerCls: "bg-muted/50 text-muted-foreground border-border/70",
        iconBgCls: "bg-sky-500/12 text-sky-600 dark:text-sky-400",
      };
  }
}

export function levelLabel(lvl?: string): string {
  switch (lvl) {
    case "domain_admin":
      return "Domain Admin";
    case "root":
      return "root";
    case "system":
      return "SYSTEM";
    case "admin":
      return "Admin";
    case "user":
      return "User";
    default:
      return lvl ?? "";
  }
}

export function healthFlagLabel(flag?: TopologyHealthFlag): string {
  switch (flag) {
    case "blocked":
      return "防火墙拦截";
    case "offline":
      return "离线 / 待唤醒";
    case "degraded":
      return "链路退化";
    default:
      return "";
  }
}

export function isHighRiskPort(port: number): boolean {
  return [22, 445, 1433, 3306, 3389, 5985, 6379, 8000, 8080, 9200, 27017].includes(port);
}
