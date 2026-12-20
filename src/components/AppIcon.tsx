import * as React from "react";
import { AppWindow } from "lucide-react";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

const iconCache = new Map<number, string | null>();

export function AppIcon({
  appId,
  iconPath,
  size = 28,
  className,
}: {
  appId: number;
  iconPath: string | null;
  size?: number;
  className?: string;
}) {
  const [src, setSrc] = React.useState<string | null>(() => iconCache.get(appId) ?? null);

  React.useEffect(() => {
    if (!iconPath) {
      setSrc(null);
      return;
    }
    if (iconCache.has(appId)) {
      setSrc(iconCache.get(appId) ?? null);
      return;
    }
    let cancelled = false;
    api
      .appIconData(appId)
      .then((data) => {
        iconCache.set(appId, data);
        if (!cancelled) setSrc(data);
      })
      .catch(() => {
        iconCache.set(appId, null);
      });
    return () => {
      cancelled = true;
    };
  }, [appId, iconPath]);

  if (!src) {
    return (
      <div
        className={cn(
          "flex items-center justify-center rounded-md border border-border bg-surface-muted text-muted-foreground shrink-0",
          className,
        )}
        style={{ width: size, height: size }}
      >
        <AppWindow style={{ width: size * 0.58, height: size * 0.58 }} />
      </div>
    );
  }
  return (
    <img
      src={src}
      alt=""
      className={cn("rounded-md object-contain shrink-0", className)}
      style={{ width: size, height: size }}
      draggable={false}
    />
  );
}

export function invalidateIconCache(appId?: number) {
  if (appId === undefined) iconCache.clear();
  else iconCache.delete(appId);
}

const pathIconCache = new Map<string, string | null>();

export function CachedIcon({
  iconPath,
  size = 32,
  className,
}: {
  iconPath: string | null;
  size?: number;
  className?: string;
}) {
  const [src, setSrc] = React.useState<string | null>(() =>
    iconPath ? (pathIconCache.get(iconPath) ?? null) : null,
  );

  React.useEffect(() => {
    if (!iconPath) {
      setSrc(null);
      return;
    }
    if (pathIconCache.has(iconPath)) {
      setSrc(pathIconCache.get(iconPath) ?? null);
      return;
    }
    let cancelled = false;
    api
      .iconDataByPath(iconPath)
      .then((data) => {
        pathIconCache.set(iconPath, data);
        if (!cancelled) setSrc(data);
      })
      .catch(() => {
        pathIconCache.set(iconPath, null);
      });
    return () => {
      cancelled = true;
    };
  }, [iconPath]);

  if (!src) {
    return (
      <div
        className={cn(
          "flex items-center justify-center rounded-md border border-border bg-surface-muted text-muted-foreground shrink-0",
          className,
        )}
        style={{ width: size, height: size }}
      >
        <AppWindow style={{ width: size * 0.54, height: size * 0.54 }} />
      </div>
    );
  }
  return (
    <img
      src={src}
      alt=""
      className={cn("rounded-md object-contain shrink-0", className)}
      style={{ width: size, height: size }}
      draggable={false}
    />
  );
}
