// Z-Ray shell preload — the ONLY bridge into the page.
// Exposes the dropped-file resolver so the dashboard can scan files
// server-side (real path) instead of uploading bytes into the renderer.
const { contextBridge, webUtils } = require("electron");

contextBridge.exposeInMainWorld("zrayShell", {
  filePath(file) {
    try {
      return webUtils.getFilePath(file) || null;
    } catch {
      return null;
    }
  },
});
