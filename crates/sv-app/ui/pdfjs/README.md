PDF.js 6.5.438 (Mozilla, Apache-2.0), unmodified files from the npm package `pdfjs-dist`:
`legacy/build/` and the two `wasm/*_nowasm_fallback.js` decoders for scanned pages.
Shows PDFs on Android, whose web view has no PDF viewer. To update, replace the files with the
same ones from a newer package. The character maps and standard fonts are left out: PDFs that do
not embed their fonts use the phone's own, and some Chinese, Japanese or Korean ones may not show.
