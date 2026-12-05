import * as React from "react";
import { cn } from "@/lib/utils";
type Tone="green"|"amber"|"red"|"blue"|"slate";
const tones:Record<Tone,string>={green:"bg-emerald-500/10 text-emerald-700 ring-emerald-600/15 dark:text-emerald-300",amber:"bg-amber-500/10 text-amber-700 ring-amber-600/15 dark:text-amber-300",red:"bg-rose-500/10 text-rose-700 ring-rose-600/15 dark:text-rose-300",blue:"bg-cyan-500/10 text-cyan-700 ring-cyan-600/15 dark:text-cyan-300",slate:"bg-slate-500/10 text-slate-600 ring-slate-500/15 dark:text-slate-300"};
export function Badge({tone="slate",className,...props}:React.HTMLAttributes<HTMLSpanElement>&{tone?:Tone}){return <span className={cn("inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-[11px] font-semibold ring-1 ring-inset",tones[tone],className)} {...props}/>;}
