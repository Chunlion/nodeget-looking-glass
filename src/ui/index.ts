// scripts/build.mjs supplies these constants. No DOM library runs in QuickJS.
declare const __LG_HTML__: string;
declare const __LG_CSP__: string;
export const renderPage = (): string => __LG_HTML__;
export const pageCSP = (): string => __LG_CSP__;
