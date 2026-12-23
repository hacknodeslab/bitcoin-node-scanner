import { cn } from "@/lib/utils";

export type DeltaDirection = "rising-good" | "rising-bad" | "neutral";

export interface StatTileProps {
  label: string;
  value: string | number;
  delta?: { value: string; direction: DeltaDirection };
  /** Optional muted sub-label rendered under the value (e.g. "303 / 1067 resolved"). */
  hint?: string;
  /** Render label and value on a single horizontal row below `md` to save vertical space. */
  compactRow?: boolean;
  className?: string;
}

/**
 * Stat tile for the explorer's 5-tile strip.
 *
 * Delta colour rule (/DESIGN.md): rising EXPOSED is bad → use `alert`. Rising
 * OK is good → use `ok`. The caller declares the direction; the tile colours
 * accordingly. There is no "auto-sign" detection: meaning is data-domain.
 */
export function StatTile({ label, value, delta, hint, compactRow, className }: StatTileProps) {
  const deltaClass =
    !delta
      ? ""
      : delta.direction === "rising-good"
        ? "text-ok"
        : delta.direction === "rising-bad"
          ? "text-alert"
          : "text-muted";

  return (
    <div
      className={cn(
        "bg-bg px-[10px] py-[6px] md:px-[14px] md:py-[10px]",
        compactRow && "flex items-center justify-between md:block",
        className,
      )}
    >
      <div className="text-label uppercase text-dim tracking-[0.5px]">{label}</div>
      <div className={cn(compactRow ? "md:mt-[3px]" : "mt-[2px] md:mt-[3px]", "text-mono-num")}>
        <span className="text-text">{value}</span>
        {delta ? (
          <span className={cn("ml-[4px] text-label", deltaClass)}>{delta.value}</span>
        ) : null}
      </div>
      {hint ? <div className="mt-[2px] text-label text-muted">{hint}</div> : null}
    </div>
  );
}
