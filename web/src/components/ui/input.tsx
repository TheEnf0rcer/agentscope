import * as React from "react";
import { cn } from "@/lib/utils";

const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  ({ className, type, ...props }, ref) => (
    <input
      type={type ?? "text"}
      className={cn(
        "flex h-9 w-full rounded-lg border border-input bg-[#080d14] px-3 py-1.5 text-sm text-foreground shadow-inner shadow-black/20 transition-colors outline-none placeholder:text-muted-foreground/70 focus-visible:border-cyan-500/60 focus-visible:ring-2 focus-visible:ring-cyan-500/15 disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      ref={ref}
      {...props}
    />
  ),
);
Input.displayName = "Input";

export { Input };
