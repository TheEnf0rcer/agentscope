import * as React from "react";
import { cn } from "@/lib/utils";

const Textarea = React.forwardRef<HTMLTextAreaElement, React.TextareaHTMLAttributes<HTMLTextAreaElement>>(
  ({ className, ...props }, ref) => (
    <textarea
      className={cn(
        "flex min-h-[96px] w-full rounded-lg border border-input bg-[#080d14] px-3 py-2 font-mono text-xs leading-relaxed text-foreground shadow-inner shadow-black/20 transition-colors outline-none placeholder:text-muted-foreground/70 focus-visible:border-cyan-500/60 focus-visible:ring-2 focus-visible:ring-cyan-500/15 disabled:cursor-not-allowed disabled:opacity-50",
        className,
      )}
      ref={ref}
      {...props}
    />
  ),
);
Textarea.displayName = "Textarea";

const Label = React.forwardRef<HTMLLabelElement, React.LabelHTMLAttributes<HTMLLabelElement>>(
  ({ className, ...props }, ref) => (
    <label ref={ref} className={cn("text-xs font-medium text-slate-300", className)} {...props} />
  ),
);
Label.displayName = "Label";

export { Textarea, Label };
