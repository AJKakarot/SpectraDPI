import { cn } from "@/lib/utils";

export const Card = ({ className, ...p }) => (
  <div className={cn("rounded-xl border bg-card text-card-foreground shadow-sm", className)} {...p} />
);
export const CardHeader = ({ className, ...p }) => (
  <div className={cn("flex items-start justify-between gap-3 p-5 pb-3", className)} {...p} />
);
export const CardTitle = ({ className, ...p }) => (
  <h3 className={cn("text-sm font-semibold leading-none tracking-tight", className)} {...p} />
);
export const CardDescription = ({ className, ...p }) => (
  <p className={cn("mt-1.5 text-xs text-muted-foreground", className)} {...p} />
);
export const CardContent = ({ className, ...p }) => <div className={cn("p-5 pt-2", className)} {...p} />;
