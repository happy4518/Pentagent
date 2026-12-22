"use client";
// Dependency-free squarified treemap (Bruls et al.) — adapted from a reference impl to BlackArc's dark theme.
// area ∝ value, fill = colorRamp[clamp(level,0,ramp-1)], labels only on tiles big enough, hover tooltip, click → onSelect.
import React, { useMemo, useState, useCallback } from "react";

export type TreemapEntity = { label: string; value: number; level: number; items?: unknown[] };

export interface TreemapProps {
  data: TreemapEntity[];
  colorRamp: string[];              // indexed by level
  width?: number;
  height?: number;
  padding?: number;
  selected?: string | null;        // label of the selected tile (for a highlight ring)
  onSelect?: (e: TreemapEntity) => void;
}

type Rect = { x: number; y: number; w: number; h: number };
type Tile = Rect & { entity: TreemapEntity };

function worstRatio(areas: number[], side: number): number {
  let sum = 0, max = -Infinity, min = Infinity;
  for (const a of areas) { sum += a; if (a > max) max = a; if (a < min) min = a; }
  if (sum <= 0) return Infinity;
  const s2 = sum * sum, side2 = side * side;
  return Math.max((side2 * max) / s2, s2 / (side2 * min));
}

function layoutSquarified(entities: TreemapEntity[], area: Rect): Tile[] {
  const tiles: Tile[] = [];
  const positive = entities.filter((e) => e.value > 0);
  const totalValue = positive.reduce((s, e) => s + e.value, 0);
  if (totalValue <= 0 || area.w <= 0 || area.h <= 0) return tiles;
  const totalArea = area.w * area.h;
  const queue = positive.map((e) => ({ entity: e, area: (e.value / totalValue) * totalArea }))
    .sort((a, b) => b.area - a.area);
  let free: Rect = { ...area };
  const layoutRow = (row: { entity: TreemapEntity; area: number }[]): void => {
    const sum = row.reduce((s, r) => s + r.area, 0);
    if (sum <= 0) return;
    if (free.w >= free.h) {
      const colW = sum / free.h; let y = free.y;
      for (const r of row) { const h = r.area / colW; tiles.push({ entity: r.entity, x: free.x, y, w: colW, h }); y += h; }
      free = { x: free.x + colW, y: free.y, w: free.w - colW, h: free.h };
    } else {
      const rowH = sum / free.w; let x = free.x;
      for (const r of row) { const w = r.area / rowH; tiles.push({ entity: r.entity, x, y: free.y, w, h: rowH }); x += w; }
      free = { x: free.x, y: free.y + rowH, w: free.w, h: free.h - rowH };
    }
  };
  let row: { entity: TreemapEntity; area: number }[] = [];
  for (const item of queue) {
    const side = Math.min(free.w, free.h);
    if (row.length === 0) { row.push(item); continue; }
    const cur = worstRatio(row.map((r) => r.area), side);
    const next = worstRatio([...row, item].map((r) => r.area), side);
    if (next <= cur) row.push(item); else { layoutRow(row); row = [item]; }
  }
  if (row.length) layoutRow(row);
  return tiles;
}

const LABEL_FONT = 12, CHAR_W = 6.6, MIN_LABEL_W = 46, MIN_LABEL_H = 18;
function fitLabel(label: string, w: number): string | null {
  if (w < MIN_LABEL_W) return null;
  const maxChars = Math.floor((w - 8) / CHAR_W);
  if (maxChars < 3) return null;
  return label.length <= maxChars ? label : label.slice(0, Math.max(1, maxChars - 1)) + "…";
}

export default function Treemap({ data, colorRamp, width = 900, height = 520, padding = 2, selected = null, onSelect }: TreemapProps) {
  const [hover, setHover] = useState<{ x: number; y: number; e: TreemapEntity } | null>(null);
  const tiles = useMemo(() => layoutSquarified(data, { x: 0, y: 0, w: width, h: height }), [data, width, height]);
  const colorFor = useCallback((level: number) =>
    colorRamp[Math.max(0, Math.min(colorRamp.length - 1, Math.round(level)))] ?? "#444", [colorRamp]);

  return (
    <div style={{ position: "relative", width, height, userSelect: "none" }} onMouseLeave={() => setHover(null)}>
      <svg width={width} height={height} role="img" aria-label="Attack surface treemap" style={{ display: "block" }}>
        {tiles.map((t, i) => {
          const x = t.x + padding / 2, y = t.y + padding / 2;
          const w = Math.max(0, t.w - padding), h = Math.max(0, t.h - padding);
          const label = fitLabel(t.entity.label, w);
          const showValue = h >= MIN_LABEL_H * 2 && label !== null;
          const on = selected != null && t.entity.label === selected;
          return (
            <g key={i} style={{ cursor: onSelect ? "pointer" : "default" }}
              onClick={() => onSelect?.(t.entity)}
              onMouseMove={(ev) => {
                const host = (ev.currentTarget.ownerSVGElement?.parentElement as HTMLElement)?.getBoundingClientRect();
                setHover({ x: ev.clientX - (host?.left ?? 0), y: ev.clientY - (host?.top ?? 0), e: t.entity });
              }}>
              <rect x={x} y={y} width={w} height={h} rx={3} fill={colorFor(t.entity.level)} fillOpacity={on ? 1 : 0.9}
                stroke={on ? "#eee" : "#0a0a0a"} strokeWidth={on ? 2 : 1} />
              {label && h >= MIN_LABEL_H && (
                <text x={x + 5} y={y + LABEL_FONT + 2} fontSize={LABEL_FONT} fontFamily="ui-sans-serif, system-ui, sans-serif"
                  fill="#0a0a0a" fontWeight={700} style={{ pointerEvents: "none" }}>{label}</text>
              )}
              {showValue && (
                <text x={x + 5} y={y + LABEL_FONT * 2 + 4} fontSize={LABEL_FONT - 1} fontFamily="ui-sans-serif, system-ui, sans-serif"
                  fill="rgba(10,10,10,0.75)" style={{ pointerEvents: "none" }}>{t.entity.value}</text>
              )}
            </g>
          );
        })}
      </svg>
      {hover && (
        <div style={{
          position: "absolute", left: Math.min(hover.x + 12, width - 190), top: Math.min(hover.y + 12, height - 56),
          pointerEvents: "none", background: "var(--panel2)", color: "var(--text)", border: "1px solid var(--line)",
          borderRadius: 6, padding: "6px 9px", fontSize: 12, boxShadow: "0 4px 14px rgba(0,0,0,0.5)", maxWidth: 220,
          whiteSpace: "nowrap", overflow: "hidden", textOverflow: "ellipsis",
        }}>
          <div style={{ fontWeight: 600 }}>{hover.e.label}</div>
          <div style={{ opacity: 0.8 }}>{hover.e.value} finding(s)</div>
        </div>
      )}
    </div>
  );
}
