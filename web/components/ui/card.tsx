import * as React from "react";
import { cn } from "@/lib/utils";
export function Card({className,...props}:React.HTMLAttributes<HTMLDivElement>){return <div className={cn("rounded-2xl border border-white/70 bg-white/70 shadow-[0_12px_40px_-28px_rgba(15,23,42,.35)] backdrop-blur-xl dark:border-white/10 dark:bg-slate-900/65",className)} {...props}/>;}
export function CardHeader({className,...props}:React.HTMLAttributes<HTMLDivElement>){return <div className={cn("flex items-start justify-between gap-3 p-5 pb-3",className)} {...props}/>;}
export function CardTitle({className,...props}:React.HTMLAttributes<HTMLHeadingElement>){return <h2 className={cn("text-sm font-semibold tracking-tight text-slate-900 dark:text-slate-100",className)} {...props}/>;}
export function CardContent({className,...props}:React.HTMLAttributes<HTMLDivElement>){return <div className={cn("px-5 pb-5",className)} {...props}/>;}
