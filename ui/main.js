/* ============================================================================
 * Z-RAY UI SHELL — bundled Electron engine (Z-Ray's own, self-contained)
 * ----------------------------------------------------------------------------
 * The Rust engine (zray.exe) serves the dashboard on 127.0.0.1 and spawns
 * this shell as the FIRST-choice UI engine — a self-contained frameless
 * Chromium window that needs no WebView2 runtime and no installed browser:
 *
 *   • frame:false + titleBarStyle:'hidden' — the dashboard's HTML titlebar
 *     is the titlebar — a native Windows app feel.
 *   • Isolated profile pinned to %LOCALAPPDATA%\ZRay\ElectronProfile.
 *   • Loads http://127.0.0.1:<port>/ with a retry loop (engine may still
 *     be binding the port on cold start).
 *   • Popup handler: /notify-popup opens as a small frameless card;
 *     every other window.open / navigation is denied (external http(s)
 *     goes through shell.openExternal only for explicit user opens).
 *   • Closing the window quits the shell — zray.exe relaunches it on the
 *     next tray/double-click focus (same relaunch contract as the
 *     system-Chromium fallback).
 * ========================================================================== */
'use strict';

const { app, BrowserWindow, shell, Menu, nativeTheme, dialog } = require('electron');
const path = require('path');
const fs = require('fs');
const os = require('os');

const IS_WINDOWS = process.platform === 'win32';

function arg(name, def) {
  const p = process.argv.find((a) => a.startsWith('--' + name + '='));
  return p ? p.slice(name.length + 3) : def;
}

// ---------------------------------------------------------------- profile
// Pin a stable, isolated Chromium profile (never shares state with the
// system-Chromium fallback or the user's daily browser).
(function pinUserData() {
  if (!IS_WINDOWS) return;
  const base = process.env.LOCALAPPDATA || os.homedir();
  const dir = path.join(base, 'ZRay', 'ElectronProfile');
  try {
    fs.mkdirSync(dir, { recursive: true });
    app.setPath('userData', dir);
    const sessions = path.join(dir, 'Session Data');
    fs.mkdirSync(sessions, { recursive: true });
    app.setPath('sessionData', sessions);
  } catch (_) { /* fall through to default userData */ }
})();

const url = arg('url', 'http://127.0.0.1:7878/');
const width = parseInt(arg('width', '1400'), 10) || 1400;
const height = parseInt(arg('height', '900'), 10) || 900;
const MAIN_TITLE = 'Z-Ray — Z-Pulse Command Center';

let mainWindow = null;

function createWindow() {
  mainWindow = new BrowserWindow({
    width: width,
    height: height,
    minWidth: 980,
    minHeight: 620,
    title: MAIN_TITLE,
    backgroundColor: '#070A12',
    show: false,
    frame: false,               // custom HTML titlebar — native app feel
    titleBarStyle: 'hidden',
    autoHideMenuBar: true,
    icon: path.join(__dirname, 'assets', 'icon.png'),
    webPreferences: {
      contextIsolation: true,
      nodeIntegration: false,
      // Preload exposes webUtils.getFilePath — dropped-file scans use the
      // real path (server-side scan, no renderer upload limits).
      sandbox: false,
      preload: require("path").join(__dirname, "preload.js"),
      webviewTag: false,        // Chromium is bundled; no external WebView
      webSecurity: true,
      safeDialogs: true,
      spellcheck: false,
      backgroundThrottling: true,
      devTools: true
    }
  });

  Menu.setApplicationMenu(null);
  nativeTheme.themeSource = 'dark';

  // Popup contract used by the dashboard ("Open /notify-popup Preview").
  mainWindow.webContents.setWindowOpenHandler(({ url: target }) => {
    if (target.indexOf('/notify-popup') !== -1) {
      return {
        action: 'allow',
        overrideBrowserWindowOptions: {
          width: 470,
          height: 285,
          frame: false,
          titleBarStyle: 'hidden',
          autoHideMenuBar: true,
          resizable: false,
          movable: false,
          title: 'Z-Ray Notification',
          backgroundColor: '#080C16',
          webPreferences: {
            contextIsolation: true,
            nodeIntegration: false,
            sandbox: true,
            webviewTag: false,
            spellcheck: false
          }
        }
      };
    }
    if (/^https?:/i.test(target)) shell.openExternal(target);
    return { action: 'deny' };
  });

  // Never navigate the shell away from the local dashboard.
  mainWindow.webContents.on('will-navigate', (event, target) => {
    if (!/^http:\/\/(127\.0\.0\.1|localhost):/.test(target)) event.preventDefault();
  });

  mainWindow.once('ready-to-show', () => mainWindow.show());
  mainWindow.on('closed', () => {
    mainWindow = null;
    app.quit(); // engine relaunches the shell on next focus
  });

  loadWithRetry(url, 0);
}

function loadWithRetry(target, attempt) {
  if (!mainWindow) return;
  mainWindow.loadURL(target).catch((err) => {
    if (attempt < 40) {
      setTimeout(() => loadWithRetry(target, attempt + 1), 250);
    } else {
      dialog.showErrorBox(
        'Z-Ray',
        'The Z-Ray dashboard did not start at ' + target + '\n\n' +
        String((err && err.message) || err)
      );
      app.quit();
    }
  });
}

app.whenReady().then(createWindow);
app.on('window-all-closed', () => app.quit());
