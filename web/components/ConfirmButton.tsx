"use client";

import { useEffect, useRef, useState } from "react";

/** A destructive action without a blocking popup: the first click arms it ("Confirm?"), a second click within a few
 *  seconds carries it out, and it quietly disarms if you move on. Smooth, inline, no browser dialog. */
export default function ConfirmButton({ onConfirm, children, confirmLabel = "Confirm?", className = "danger small", title }: {
  onConfirm: () => void;
  children: React.ReactNode;
  confirmLabel?: string;
  className?: string;
  title?: string;
}) {
  const [armed, setArmed] = useState(false);
  const timer = useRef<number | undefined>(undefined);
  useEffect(() => () => window.clearTimeout(timer.current), []);
  return (
    <button
      type="button"
      className={`${className}${armed ? " armed" : ""}`}
      title={title}
      onClick={(e) => {
        e.stopPropagation();
        e.preventDefault();
        if (armed) {
          window.clearTimeout(timer.current);
          setArmed(false);
          onConfirm();
        } else {
          setArmed(true);
          timer.current = window.setTimeout(() => setArmed(false), 3000);
        }
      }}
    >
      {armed ? confirmLabel : children}
    </button>
  );
}
