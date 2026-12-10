import * as TabsPrimitive from "@radix-ui/react-tabs";
import { cn } from "@/lib/utils";

export const Tabs = TabsPrimitive.Root;

export const TabsList = ({ className, ...p }) => (
  <TabsPrimitive.List
    className={cn("inline-flex h-10 items-center gap-1 rounded-lg bg-muted p-1 text-muted-foreground", className)}
    {...p}
  />
);

export const TabsTrigger = ({ className, ...p }) => (
  <TabsPrimitive.Trigger
    className={cn(
      "inline-flex cursor-pointer items-center gap-2 rounded-md px-3.5 py-1.5 text-sm font-medium transition-all focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring/50 data-[state=active]:bg-card data-[state=active]:text-foreground data-[state=active]:shadow-sm [&_svg]:size-4",
      className
    )}
    {...p}
  />
);

export const TabsContent = ({ className, ...p }) => (
  <TabsPrimitive.Content className={cn("mt-5 focus-visible:outline-none", className)} {...p} />
);
