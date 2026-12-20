import type { PublicSettings } from "./types";

export function systemPrefersDark(): boolean {
  try {
    return window.matchMedia("(prefers-color-scheme: dark)").matches;
  } catch {
    return false;
  }
}

/**
 * Apply public appearance settings to the document root. Returns whether the
 * effective theme is dark.
 */
export function applyTheme(ps: Pick<PublicSettings, "theme" | "accent" | "reduceAnimations">): boolean {
  const root = document.documentElement;
  const dark = ps.theme === "dark" || (ps.theme === "system" && systemPrefersDark());
  root.classList.toggle("dark", dark);
  root.dataset.accent = ps.accent || "blue";
  root.classList.toggle("reduce-motion", !!ps.reduceAnimations);
  return dark;
}
