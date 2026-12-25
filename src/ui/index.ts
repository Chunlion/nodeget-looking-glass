// scripts/build.mjs supplies these constants. No DOM library runs in QuickJS.
declare const __LG_HTML__: string;
export const renderPage = (): string => __LG_HTML__;
