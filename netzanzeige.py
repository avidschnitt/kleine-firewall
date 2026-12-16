#!/usr/bin/env python3
"""Netzanzeige - zeigt in der Taskleiste mit zwei Balkenreihen, wie viel gerade
ins Netz hinausgeht (oben, rosa) und hereinkommt (unten, blau). Ein Klick auf das
Symbol oeffnet darueber ein kleines Fenster mit grossen Balken und den Werten.

Veraendert nichts am Rechner, sperrt nichts und braucht keine Administratorrechte.
Nur Python-Standardbibliothek; laeuft nur unter Windows.
"""
import ctypes
import os
import platform
import sys
import threading
import time
import traceback

APP = "Netzanzeige"
VERSION = "1.2"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"  # Autostart nur fuer diesen Benutzer
LEVELS = (1024, 10 * 1024, 100 * 1024, 1024 ** 2, 10 * 1024 ** 2)  # Bytes/s je Balken-Stufe
FINE = tuple(1024 * 10240 ** (i / 6) for i in range(7))  # Pegel im Klick-Fenster: 7 Glieder, 1 KB/s bis 10 MB/s
C_OUT, C_IN, C_DIM = b"\xf0\x8c\xe5\xff", b"\xff\xa8\x6a\xff", b"\x80\x80\x80\xff"  # Blau-Gruen-Rot-Deckkraft


# ---------------------------------------------------------------- Hilfen

def level(rate, limits=LEVELS):
    return sum(1 for limit in limits if rate >= limit)


def fmt_rate(rate):
    if rate >= 1024 ** 2:
        return f"{rate / 1024 ** 2:.1f} MB/s".replace(".", ",")
    return f"{int(rate / 1024)} KB/s"


def icon_pixels(size, lvl_in, lvl_out):
    """Zwei Balkenreihen: oben Out, unten In. Liefert Bildpunkte (BGRA) von oben nach unten."""
    px = bytearray(size * size * 4)
    n = len(LEVELS)
    gap = max(1, round(size / 16))
    seg = (size - gap * (n - 1)) // n
    x0 = (size - (seg * n + gap * (n - 1))) // 2
    margin = max(1, size // 8)
    row_h = (size - 2 * margin - gap) // 2
    for row, (lvl, color) in enumerate(((lvl_out, C_OUT), (lvl_in, C_IN))):
        y0 = margin + row * (row_h + gap)
        for i in range(n):
            c = color if i < lvl else C_DIM
            for y in range(y0, y0 + row_h):
                start = (y * size + x0 + i * (seg + gap)) * 4
                px[start:start + seg * 4] = c * seg
    return bytes(px)


def colorref(bgra):
    return int.from_bytes(bgra[:3], "big")


def popup_layout(scale):
    """Masse des Klick-Fensters in Bildpunkten: (Breite, Hoehe, Schriftgroesse, Zeilen).
    Je Zeile: Feld fuer den Namen, sieben Glieder, Feld fuer den Wert - jeweils (links, oben, rechts, unten)."""
    def box(*v):
        return tuple(round(x * scale) for x in v)
    rows = []
    n, x0, gap = len(FINE), round(34 * scale), max(1, int(scale + 0.5))
    bar = int((43 * scale - gap * (n - 1)) / n)  # ganze Bildpunkte, damit alle Glieder gleich breit sind
    for top in (6, 22):
        _, y0, _, y1 = box(0, top + 2, 0, top + 12)
        bars = [(x0 + i * (bar + gap), y0, x0 + i * (bar + gap) + bar, y1) for i in range(n)]
        rows.append((box(8, top, 33, top + 14), bars, box(79, top, 146, top + 14)))
    return round(154 * scale), round(42 * scale), round(12 * scale), rows


def popup_place(icon, work, width, height, gap):
    """Fenster ueber dem Symbol, immer ganz im freien Bereich des Bildschirms."""
    x = (icon[0] + icon[2] - width) // 2
    y = min(icon[1], work[3]) - height - gap
    x = max(work[0] + gap, min(x, work[2] - width - gap))
    return x, max(work[1] + gap, y)


def log_file():
    return os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), APP, "log.txt")


def log(text):
    try:
        path = log_file()
        os.makedirs(os.path.dirname(path), exist_ok=True)
        if os.path.exists(path) and os.path.getsize(path) > 100000:
            os.remove(path)
        with open(path, "a", encoding="utf-8") as f:
            f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + str(text) + "\n")
    except OSError:
        pass


def message(text):
    log("Meldung: " + text)
    try:
        ctypes.windll.user32.MessageBoxW(None, text, APP, 0x30)
    except Exception:
        print(text, file=sys.stderr)


# ---------------------------------------------------------------- Autostart

def start_command():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    runner = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return f'"{runner if os.path.exists(runner) else sys.executable}" "{os.path.abspath(__file__)}"'


def autostart():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY) as key:
            winreg.QueryValueEx(key, APP)
            return True
    except OSError:
        return False


def set_autostart(on):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY, 0, winreg.KEY_SET_VALUE) as key:
        if on:
            winreg.SetValueEx(key, APP, 0, winreg.REG_SZ, start_command())
        else:
            try:
                winreg.DeleteValue(key, APP)
            except FileNotFoundError:
                pass


# ---------------------------------------------------------------- Datenverkehr

class WinNet:
    """Gesamter Datenverkehr aller Netzwerkkarten in Bytes pro Sekunde (herein, hinaus)."""

    def __init__(self):
        from ctypes import wintypes as w

        class Row(ctypes.Structure):
            _fields_ = ([("wszName", w.WCHAR * 256)] +
                        [(n, w.DWORD) for n in ("dwIndex", "dwType", "dwMtu", "dwSpeed", "dwPhysAddrLen")] +
                        [("bPhysAddr", ctypes.c_ubyte * 8)] +
                        [(n, w.DWORD) for n in (
                            "dwAdminStatus", "dwOperStatus", "dwLastChange", "dwInOctets", "dwInUcastPkts",
                            "dwInNUcastPkts", "dwInDiscards", "dwInErrors", "dwInUnknownProtos", "dwOutOctets",
                            "dwOutUcastPkts", "dwOutNUcastPkts", "dwOutDiscards", "dwOutErrors", "dwOutQLen",
                            "dwDescrLen")] +
                        [("bDescr", ctypes.c_ubyte * 256)])
        self.Row = Row
        self.prev = {}
        self.when = time.time()

    def _counters(self):
        from ctypes import wintypes as w
        api = ctypes.windll.iphlpapi
        size = w.ULONG(0)
        api.GetIfTable(None, ctypes.byref(size), False)
        buf = ctypes.create_string_buffer(max(size.value, 4))
        if api.GetIfTable(buf, ctypes.byref(size), False) != 0:
            return {}
        count = w.DWORD.from_buffer(buf).value
        rows = (self.Row * count).from_buffer(buf, 4)
        totals = {}
        for r in rows:
            if r.dwType == 24 or not r.dwPhysAddrLen:  # Loopback und Pseudo-Schnittstellen
                continue
            mac = bytes(r.bPhysAddr[:r.dwPhysAddrLen])
            # Filter-Schichten melden dieselbe Karte mehrfach -> je Karte nur einmal zaehlen
            old = totals.get(mac, (0, 0))
            totals[mac] = (max(old[0], r.dwInOctets), max(old[1], r.dwOutOctets))
        return totals

    def sample(self):
        now, cur = time.time(), self._counters()
        dt = max(now - self.when, 0.2)
        rate = [0.0, 0.0]
        for mac, vals in cur.items():
            old = self.prev.get(mac)
            for i in (0, 1):
                diff = (vals[i] - old[i]) % 2 ** 32 if old else 0  # 32-Bit-Zaehler laufen ueber
                if diff < 2 ** 31:
                    rate[i] += diff / dt
        self.prev, self.when = cur, now
        return rate[0], rate[1]


# ---------------------------------------------------------------- Taskleiste

class Tray:
    ICON_MSG = 0x8001

    def __init__(self):
        self.hwnd = None
        self.added = False
        self.icons = {}
        self.rates = (0.0, 0.0)
        self.ticks = 0
        self.pop = None  # kleines Fenster beim Klick auf das Symbol
        self.scale = 1.0
        self.skip_click = False
        self.test_rates = self.test_scale = None  # nur fuer den Selbsttest

    def close(self):
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(ctypes.c_void_p(self.hwnd), 0x0010, 0, 0)  # WM_CLOSE

    def run(self):
        from ctypes import wintypes as w
        H, P = ctypes.c_void_p, ctypes.POINTER
        u, g, sh, k = ctypes.windll.user32, ctypes.windll.gdi32, ctypes.windll.shell32, ctypes.windll.kernel32
        WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, H, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)

        class WNDCLASS(ctypes.Structure):
            _fields_ = [("style", ctypes.c_uint), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                        ("cbWndExtra", ctypes.c_int), ("hInstance", H), ("hIcon", H), ("hCursor", H),
                        ("hbrBackground", H), ("lpszMenuName", w.LPCWSTR), ("lpszClassName", w.LPCWSTR)]

        class ICONINFO(ctypes.Structure):
            _fields_ = [("fIcon", w.BOOL), ("xHotspot", w.DWORD), ("yHotspot", w.DWORD),
                        ("hbmMask", H), ("hbmColor", H)]

        class NID(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", H), ("uID", ctypes.c_uint), ("uFlags", ctypes.c_uint),
                        ("uCallbackMessage", ctypes.c_uint), ("hIcon", H), ("szTip", w.WCHAR * 128),
                        ("dwState", w.DWORD), ("dwStateMask", w.DWORD), ("szInfo", w.WCHAR * 256),
                        ("uVersion", ctypes.c_uint), ("szInfoTitle", w.WCHAR * 64), ("dwInfoFlags", w.DWORD),
                        ("guidItem", ctypes.c_ubyte * 16), ("hBalloonIcon", H)]

        u.DefWindowProcW.argtypes = [H, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        u.DefWindowProcW.restype = ctypes.c_ssize_t
        u.CreateWindowExW.argtypes = [w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD] + [ctypes.c_int] * 4 + [H, H, H, H]
        u.CreateWindowExW.restype = H
        u.RegisterClassW.argtypes = [P(WNDCLASS)]
        u.DestroyWindow.argtypes = [H]
        u.SetTimer.argtypes = [H, ctypes.c_size_t, ctypes.c_uint, H]
        u.PostMessageW.argtypes = [H, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        u.GetMessageW.argtypes = [P(w.MSG), H, ctypes.c_uint, ctypes.c_uint]
        u.TranslateMessage.argtypes = u.DispatchMessageW.argtypes = [P(w.MSG)]
        u.CreateIconIndirect.argtypes = [P(ICONINFO)]
        u.CreateIconIndirect.restype = H
        u.CreatePopupMenu.restype = H
        u.AppendMenuW.argtypes = [H, ctypes.c_uint, ctypes.c_size_t, w.LPCWSTR]
        u.TrackPopupMenu.argtypes = [H, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_int, H, H]
        u.DestroyMenu.argtypes = [H]
        u.SetForegroundWindow.argtypes = [H]
        g.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint, ctypes.c_char_p]
        g.CreateBitmap.restype = H
        g.DeleteObject.argtypes = [H]
        k.GetModuleHandleW.argtypes = [w.LPCWSTR]
        k.GetModuleHandleW.restype = H
        sh.Shell_NotifyIconW.argtypes = [w.DWORD, P(NID)]

        class PAINT(ctypes.Structure):
            _fields_ = [("hdc", H), ("fErase", w.BOOL), ("rcPaint", w.RECT), ("fRestore", w.BOOL),
                        ("fIncUpdate", w.BOOL), ("rgbReserved", ctypes.c_ubyte * 32)]

        class NIDENT(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("hWnd", H), ("uID", ctypes.c_uint), ("guidItem", ctypes.c_ubyte * 16)]

        class MONITORINFO(ctypes.Structure):
            _fields_ = [("cbSize", w.DWORD), ("rcMonitor", w.RECT), ("rcWork", w.RECT), ("dwFlags", w.DWORD)]

        u.BeginPaint.argtypes = u.EndPaint.argtypes = [H, P(PAINT)]
        u.BeginPaint.restype = H
        u.InvalidateRect.argtypes = [H, H, w.BOOL]
        u.ShowWindow.argtypes = [H, ctypes.c_int]
        u.IsWindowVisible.argtypes = [H]
        u.SetWindowPos.argtypes = [H, H] + [ctypes.c_int] * 4 + [ctypes.c_uint]
        u.FillRect.argtypes = u.FrameRect.argtypes = [H, P(w.RECT), H]
        u.DrawTextW.argtypes = [H, w.LPCWSTR, ctypes.c_int, P(w.RECT), ctypes.c_uint]
        u.MonitorFromRect.argtypes = [P(w.RECT), w.DWORD]
        u.MonitorFromRect.restype = H
        u.GetMonitorInfoW.argtypes = [H, P(MONITORINFO)]
        g.CreateSolidBrush.argtypes = [w.DWORD]
        g.CreateCompatibleDC.argtypes = g.DeleteDC.argtypes = [H]
        g.CreateCompatibleBitmap.argtypes = [H, ctypes.c_int, ctypes.c_int]
        g.SelectObject.argtypes = [H, H]
        g.SetTextColor.argtypes = [H, w.DWORD]
        g.SetBkMode.argtypes = [H, ctypes.c_int]
        g.BitBlt.argtypes = [H] + [ctypes.c_int] * 4 + [H, ctypes.c_int, ctypes.c_int, w.DWORD]
        g.CreateFontW.argtypes = [ctypes.c_int] * 5 + [w.DWORD] * 8 + [w.LPCWSTR]
        for fn in (g.CreateSolidBrush, g.CreateCompatibleDC, g.CreateCompatibleBitmap, g.SelectObject, g.CreateFontW):
            fn.restype = H
        sh.Shell_NotifyIconGetRect.argtypes = [P(NIDENT), P(w.RECT)]

        size = u.GetSystemMetrics(49) or 16  # Groesse kleiner Symbole, passt sich der Bildschirm-Skalierung an
        net = WinNet()
        net.sample()
        taskbar_created = u.RegisterWindowMessageW("TaskbarCreated")

        def icon(lvl_in, lvl_out):
            if (lvl_in, lvl_out) not in self.icons:
                mask_row = ((size + 15) // 16) * 2
                color = g.CreateBitmap(size, size, 1, 32, icon_pixels(size, lvl_in, lvl_out))
                mask = g.CreateBitmap(size, size, 1, 1, b"\x00" * (mask_row * size))
                info = ICONINFO(True, 0, 0, mask, color)
                self.icons[(lvl_in, lvl_out)] = u.CreateIconIndirect(ctypes.byref(info))
                g.DeleteObject(color)
                g.DeleteObject(mask)
            return self.icons[(lvl_in, lvl_out)]

        def nid(flags=0):
            n = NID()
            n.cbSize, n.hWnd, n.uID, n.uFlags, n.uCallbackMessage = ctypes.sizeof(NID), self.hwnd, 1, flags, self.ICON_MSG
            return n

        def tick():
            rate_in, rate_out = net.sample()
            if self.test_rates:
                rate_in, rate_out = self.test_rates
            self.rates = (rate_in, rate_out)
            self.ticks += 1
            n = nid(1 | 2 | 4)  # Nachricht, Symbol, Text
            n.hIcon = icon(level(rate_in), level(rate_out))
            n.szTip = f"{APP} {VERSION}\nOut {fmt_rate(rate_out)}  ·  In {fmt_rate(rate_in)}"[:127]
            if self.added:
                sh.Shell_NotifyIconW(1, ctypes.byref(n))
            else:
                self.added = bool(sh.Shell_NotifyIconW(0, ctypes.byref(n)))
            if self.pop and u.IsWindowVisible(self.pop):
                u.InvalidateRect(self.pop, None, False)

        def toggle_popup():
            if u.IsWindowVisible(self.pop):
                u.ShowWindow(self.pop, 0)
                return
            ident = NIDENT()
            ident.cbSize, ident.hWnd, ident.uID = ctypes.sizeof(NIDENT), self.hwnd, 1
            rect = w.RECT()
            if sh.Shell_NotifyIconGetRect(ctypes.byref(ident), ctypes.byref(rect)) != 0:
                point = w.POINT()  # Ort des Symbols unbekannt -> Mauszeiger nehmen
                u.GetCursorPos(ctypes.byref(point))
                rect = w.RECT(point.x, point.y, point.x + 1, point.y + 1)
            monitor = u.MonitorFromRect(ctypes.byref(rect), 2)
            info = MONITORINFO()
            info.cbSize = ctypes.sizeof(MONITORINFO)
            u.GetMonitorInfoW(monitor, ctypes.byref(info))
            dpi = ctypes.c_uint(96)
            try:
                ctypes.windll.shcore.GetDpiForMonitor(H(monitor), 0, ctypes.byref(dpi), ctypes.byref(ctypes.c_uint()))
            except (OSError, AttributeError):
                pass
            self.scale = self.test_scale or dpi.value / 96
            width, height = popup_layout(self.scale)[:2]
            work = info.rcWork
            x, y = popup_place((rect.left, rect.top, rect.right, rect.bottom),
                               (work.left, work.top, work.right, work.bottom), width, height, round(10 * self.scale))
            u.SetWindowPos(self.pop, H(-1), x, y, width, height, 0x0010 | 0x0040)  # vorn, ohne Fokus, sichtbar
            u.InvalidateRect(self.pop, None, False)

        def paint_popup():
            width, height, font_size, rows = popup_layout(self.scale)
            ps = PAINT()
            screen = u.BeginPaint(self.pop, ctypes.byref(ps))
            dc = g.CreateCompatibleDC(screen)  # erst im Speicher zeichnen, sonst flackert es
            bitmap = g.CreateCompatibleBitmap(screen, width, height)
            font = g.CreateFontW(-font_size, 0, 0, 0, 700, 0, 0, 0, 1, 0, 0, 5, 0, "Segoe UI")
            old_bitmap, old_font = g.SelectObject(dc, bitmap), g.SelectObject(dc, font)

            def fill(box, color, frame=False):
                brush = g.CreateSolidBrush(color)
                (u.FrameRect if frame else u.FillRect)(dc, ctypes.byref(w.RECT(*box)), brush)
                g.DeleteObject(brush)

            fill((0, 0, width, height), 0x202020)
            if not self.rounded:
                fill((0, 0, width, height), 0x555555, frame=True)
            g.SetTextColor(dc, 0xFFFFFF)
            g.SetBkMode(dc, 1)
            rate_in, rate_out = self.rates
            for (name, rate, color), (left, bars, right) in zip((("Out", rate_out, C_OUT), ("In", rate_in, C_IN)), rows):
                u.DrawTextW(dc, name, -1, ctypes.byref(w.RECT(*left)), 0x0004 | 0x0020 | 0x0100)
                for i, box in enumerate(bars):
                    fill(box, colorref(color if i < level(rate, FINE) else C_DIM))
                u.DrawTextW(dc, fmt_rate(rate), -1, ctypes.byref(w.RECT(*right)), 0x0002 | 0x0004 | 0x0020 | 0x0100)
            g.BitBlt(screen, 0, 0, width, height, dc, 0, 0, 0x00CC0020)
            g.SelectObject(dc, old_bitmap)
            g.SelectObject(dc, old_font)
            g.DeleteObject(bitmap)
            g.DeleteObject(font)
            g.DeleteDC(dc)
            u.EndPaint(self.pop, ctypes.byref(ps))

        def menu():
            point = w.POINT()
            u.GetCursorPos(ctypes.byref(point))
            popup = u.CreatePopupMenu()
            u.AppendMenuW(popup, 0x0001, 0, f"{APP} {VERSION}")  # grau, nur zur Anzeige
            u.AppendMenuW(popup, 0x0800, 0, None)  # Trennlinie
            u.AppendMenuW(popup, 0x0008 if autostart() else 0, 1, "Mit Windows starten")
            u.AppendMenuW(popup, 0x0800, 0, None)
            u.AppendMenuW(popup, 0, 2, "Beenden")
            u.SetForegroundWindow(self.hwnd)  # sonst schliesst sich das Menue nicht beim Wegklicken
            choice = u.TrackPopupMenu(popup, 0x0100 | 0x0002 | 0x0080, point.x, point.y, 0, self.hwnd, None)
            u.DestroyMenu(popup)
            if choice == 1:
                try:
                    set_autostart(not autostart())
                except OSError as e:
                    message(f"Autostart konnte nicht geändert werden: {e}")
            elif choice == 2:
                self.close()

        def wndproc(hwnd, msg, wparam, lparam):
            try:
                if self.pop and hwnd == self.pop:
                    if msg == 0x000F:  # zeichnen
                        paint_popup()
                        return 0
                    if msg == 0x0014:  # Hintergrund nicht loeschen, sonst flackert es
                        return 1
                    if msg == 0x0021:  # Klick ins Fenster nimmt anderen Programmen nicht den Fokus
                        return 3
                    if msg == 0x0010:
                        u.ShowWindow(hwnd, 0)
                        return 0
                    return u.DefWindowProcW(hwnd, msg, wparam, lparam)
                if msg == 0x0113:  # Zeitgeber
                    tick()
                elif msg == self.ICON_MSG and (lparam & 0xFFFF) == 0x0205:  # rechte Maustaste
                    menu()
                elif msg == self.ICON_MSG and (lparam & 0xFFFF) == 0x0203:  # Doppelklick zaehlt als ein Klick
                    self.skip_click = True
                elif msg == self.ICON_MSG and (lparam & 0xFFFF) == 0x0202:  # linke Maustaste
                    if not self.skip_click:
                        toggle_popup()
                    self.skip_click = False
                elif msg == taskbar_created:  # Explorer neu gestartet -> Symbol neu anlegen
                    self.added = False
                elif msg == 0x0010:  # schliessen
                    sh.Shell_NotifyIconW(2, ctypes.byref(nid()))
                    u.DestroyWindow(hwnd)
                    return 0
                elif msg == 0x0002:
                    u.PostQuitMessage(0)
                    return 0
            except Exception:
                log(traceback.format_exc())
            return u.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._proc = WNDPROC(wndproc)  # Verweis halten, sonst raeumt Python die Funktion weg
        wc = WNDCLASS()
        wc.lpfnWndProc, wc.hInstance, wc.lpszClassName = self._proc, k.GetModuleHandleW(None), "NetzanzeigeTray"
        u.RegisterClassW(ctypes.byref(wc))
        self.hwnd = u.CreateWindowExW(0, wc.lpszClassName, APP, 0, 0, 0, 0, 0, None, None, wc.hInstance, None)
        if not self.hwnd:
            raise OSError("Fenster konnte nicht angelegt werden")
        # immer vorn, kein Eintrag in der Taskleiste, nimmt keinen Fokus
        self.pop = u.CreateWindowExW(0x00000008 | 0x00000080 | 0x08000000, wc.lpszClassName, APP, 0x80000000,
                                     0, 0, 10, 10, None, None, wc.hInstance, None)
        if not self.pop:
            raise OSError("Klick-Fenster konnte nicht angelegt werden")
        self.rounded = False
        try:  # runde Ecken und Rand gibt es erst ab Windows 11
            dwm = ctypes.windll.dwmapi.DwmSetWindowAttribute
            dwm.argtypes = [H, w.DWORD, H, w.DWORD]
            corner, border = ctypes.c_int(2), w.DWORD(0x555555)
            self.rounded = (dwm(self.pop, 33, ctypes.byref(corner), 4) == 0 and
                            dwm(self.pop, 34, ctypes.byref(border), 4) == 0)
        except (OSError, AttributeError):
            pass
        tick()
        u.SetTimer(self.hwnd, 1, 1000, None)
        msg = w.MSG()
        while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u.TranslateMessage(ctypes.byref(msg))
            u.DispatchMessageW(ctypes.byref(msg))


# ---------------------------------------------------------------- Selbsttest (nur beim Bauen)

def grab_screen(box):
    """Bildschirm-Ausschnitt als Bildpunkte (BGRA, von oben nach unten)."""
    import struct
    H = ctypes.c_void_p
    u, g = ctypes.WinDLL("user32"), ctypes.WinDLL("gdi32")  # eigene Kopien, eigene Typangaben
    for fn in (u.GetDC, g.CreateCompatibleDC, g.CreateCompatibleBitmap, g.SelectObject):
        fn.restype = H
    x, y, width, height = box
    screen = H(u.GetDC(None))
    dc = H(g.CreateCompatibleDC(screen))
    bitmap = H(g.CreateCompatibleBitmap(screen, width, height))
    old = H(g.SelectObject(dc, bitmap))
    g.BitBlt(dc, 0, 0, width, height, screen, x, y, 0x00CC0020)
    g.SelectObject(dc, old)
    info = ctypes.create_string_buffer(struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 32, 0, 0, 0, 0, 0, 0), 64)
    data = ctypes.create_string_buffer(width * height * 4)
    g.GetDIBits(dc, bitmap, 0, height, data, info, 0)
    g.DeleteObject(bitmap)
    g.DeleteDC(dc)
    u.ReleaseDC(None, screen)
    return data.raw


def png_lines(width, height, pixels):
    """Bild als PNG in Textzeilen, damit es im Protokoll des Builds steht."""
    import base64
    import struct
    import zlib

    def chunk(kind, body):
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
    raw = bytearray()
    for y in range(height):
        row = pixels[y * width * 4:(y + 1) * width * 4]
        rgb = bytearray(width * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = row[2::4], row[1::4], row[0::4]
        raw += b"\0" + rgb
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)) +
           chunk(b"IDAT", zlib.compress(bytes(raw), 9)) + chunk(b"IEND", b""))
    text = base64.b64encode(png).decode()
    return [text[i:i + 200] for i in range(0, len(text), 200)]


def selftest(path, tray):
    lines = [f"{APP} {VERSION} Selbsttest"]
    images = []

    def check(name, fn):
        try:
            lines.append(f"OK     {name}: {fn()}")
        except Exception as e:
            lines.append(f"FEHLER {name}: {type(e).__name__}: {e}")

    def tray_state():
        if not tray.added:
            raise RuntimeError("Symbol nicht angelegt")
        if tray.ticks < 3:
            raise RuntimeError(f"Anzeige aktualisiert sich nicht ({tray.ticks} Takte)")
        return f"Symbol angelegt, {tray.ticks} Takte, {len(tray.icons)} Bilder, zuletzt {tray.rates}"

    def network():
        net = WinNet()
        net.sample()
        time.sleep(1)
        rates = net.sample()
        if not net.prev:
            raise RuntimeError("keine Netzwerkkarte gefunden")
        return f"{len(net.prev)} Karten, {rates}"

    def autostart_switch():
        before = autostart()
        set_autostart(True)
        on = autostart()
        set_autostart(False)
        off = autostart()
        if before:
            set_autostart(True)
        if not on or off:
            raise RuntimeError(f"an={on} aus={off}")
        return f"ein- und ausschaltbar (vorher {before})"

    def click_window():
        from ctypes import wintypes as w
        u = ctypes.WinDLL("user32")

        def visible():
            return bool(u.IsWindowVisible(ctypes.c_void_p(tray.pop)))

        def click(*events):
            for event in events:
                u.PostMessageW(ctypes.c_void_p(tray.hwnd), tray.ICON_MSG, ctypes.c_size_t(1), ctypes.c_ssize_t(event))
            time.sleep(2.5)

        result = []
        tray.test_rates = (112.4 * 1024 ** 2, 1023 * 1024)  # laengste Texte
        for scale in (1.0, 1.5):
            tray.test_scale = scale
            click(0x0201, 0x0202)
            if not visible():
                raise RuntimeError(f"Fenster oeffnet sich nicht ({scale})")
            rect, work = w.RECT(), w.RECT()
            u.GetWindowRect(ctypes.c_void_p(tray.pop), ctypes.byref(rect))
            u.SystemParametersInfoW(0x0030, 0, ctypes.byref(work), 0)
            if rect.left < work.left or rect.top < work.top or rect.right > work.right or rect.bottom > work.bottom:
                raise RuntimeError("Fenster liegt nicht ganz im freien Bereich")
            width, height = rect.right - rect.left, rect.bottom - rect.top
            if (width, height) != popup_layout(scale)[:2]:
                raise RuntimeError(f"falsche Groesse {width}x{height}")
            area = (rect.left - 40, rect.top - 40, width + 80, height + 110)
            pixels = grab_screen(area)
            images.extend(f"BILD{int(scale * 100)} {line}" for line in png_lines(area[2], area[3], pixels))
            for color in (C_OUT, C_IN, C_DIM):
                if pixels.count(color[:3]) < 60:
                    raise RuntimeError(f"Balkenfarbe {color[:3].hex()} fehlt im Bild")
            result.append(f"{width}x{height} bei {rect.left},{rect.top}")
            click(0x0201, 0x0202)
            if visible():
                raise RuntimeError("zweiter Klick schliesst nicht")
        click(0x0201, 0x0202, 0x0203, 0x0202)
        if not visible():
            raise RuntimeError("Doppelklick schliesst sofort wieder")
        click(0x0201, 0x0202)
        tray.test_rates = tray.test_scale = None
        return ", ".join(result) + f", runde Ecken {tray.rounded}"

    time.sleep(8)
    check("Taskleiste", tray_state)
    check("Klick-Fenster", click_window)
    check("Datenverkehr", network)
    check("Autostart", autostart_switch)
    check("Bildgroessen", lambda: [len(icon_pixels(s, 3, 5)) == s * s * 4 or 1 / 0 for s in (16, 20, 24, 32)] and "ok")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines + images) + "\n")
    finally:
        tray.close()


# ---------------------------------------------------------------- Start

def run():
    if platform.system() != "Windows":
        print("Die Netzanzeige laeuft nur unter Windows.")
        return 1
    try:  # echte Bildschirm-Pixel, damit das Symbol bei 150 % scharf ist
        ctypes.windll.user32.SetProcessDpiAwarenessContext(ctypes.c_void_p(-4))
    except Exception:
        pass
    test_file = sys.argv[sys.argv.index("--selbsttest") + 1] if "--selbsttest" in sys.argv else None
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.restype = ctypes.c_void_p
    mutex = kernel.CreateMutexW(None, False, "Local\\Netzanzeige")
    if kernel.GetLastError() == 183 and not test_file:  # laeuft schon
        return 0
    tray = Tray()
    if test_file:
        guard = threading.Timer(90, lambda: os._exit(3))  # haengt nie fest
        guard.daemon = True
        guard.start()
        threading.Thread(target=selftest, args=(test_file, tray), daemon=True).start()
    tray.run()
    del mutex
    return 0


def main():
    try:
        return run()
    except Exception:
        log(traceback.format_exc())
        message("Die Netzanzeige konnte nicht starten:\n\n" + traceback.format_exc()[-800:])
        return 1


if __name__ == "__main__":
    sys.exit(main())
