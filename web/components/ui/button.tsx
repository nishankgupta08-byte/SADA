"use client";
import * as React from "react";
import { cva, type VariantProps } from "class-variance-authority";
import { cn } from "@/lib/utils";
const variants=cva("inline-flex items-center justify-center gap-2 whitespace-nowrap rounded-xl text-sm font-semibold transition-all duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500/60 disabled:pointer-events-none disabled:opacity-50",{variants:{variant:{default:"bg-slate-950 text-white hover:bg-slate-800 dark:bg-cyan-300 dark:text-slate-950",secondary:"border border-slate-200 bg-white/70 text-slate-700 hover:bg-white dark:border-white/10 dark:bg-white/5 dark:text-slate-200",ghost:"text-slate-500 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-400 dark:hover:bg-white/8",danger:"bg-rose-500/10 text-rose-600"},size:{default:"h-10 px-4",sm:"h-8 rounded-lg px-3 text-xs",icon:"size-10"}},defaultVariants:{variant:"default",size:"default"}});
export interface ButtonProps extends React.ButtonHTMLAttributes<HTMLButtonElement>,VariantProps<typeof variants>{}
export function Button({className,variant,size,...props}:ButtonProps){return <button className={cn(variants({variant,size,className}))} {...props}/>;}
