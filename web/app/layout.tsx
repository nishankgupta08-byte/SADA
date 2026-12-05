import type { Metadata } from "next";
import "./globals.css";
export const metadata:Metadata={title:"SADA — Security Intelligence",description:"A clear view of your website security posture."};
export default function RootLayout({children}:{children:React.ReactNode}){return <html lang="en" suppressHydrationWarning><body>{children}</body></html>;}
