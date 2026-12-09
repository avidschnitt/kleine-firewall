#!/usr/bin/env python3
"""Netzanzeige - zeigt in der Taskleiste mit zwei Balkenreihen, wie viel gerade
ins Netz hinausgeht (oben, rosa) und hereinkommt (unten, blau).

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
VERSION = "1.0"
RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"  # Autostart nur fuer diesen Benutzer
LEVELS = (1024, 10 * 1024, 100 * 1024, 1024 ** 2, 10 * 1024 ** 2)  # Bytes/s je Balken-Stufe
C_OUT, C_IN, C_DIM = b"\xf0\x8c\xe5\xff", b"\xff\xa8\x6a\xff", b"\x80\x80\x80\xff"  # Blau-Gruen-Rot-Deckkraft


# ---------------------------------------------------------------- Hilfen

def level(rate):
    return sum(1 for limit in LEVELS if rate >= limit)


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
            self.rates = (rate_in, rate_out)
            self.ticks += 1
            n = nid(1 | 2 | 4)  # Nachricht, Symbol, Text
            n.hIcon = icon(level(rate_in), level(rate_out))
            n.szTip = f"{APP} {VERSION}\nOut {fmt_rate(rate_out)}  ·  In {fmt_rate(rate_in)}"[:127]
            if self.added:
                sh.Shell_NotifyIconW(1, ctypes.byref(n))
            else:
                self.added = bool(sh.Shell_NotifyIconW(0, ctypes.byref(n)))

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
                if msg == 0x0113:  # Zeitgeber
                    tick()
                elif msg == self.ICON_MSG and (lparam & 0xFFFF) == 0x0205:  # rechte Maustaste
                    menu()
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
        tick()
        u.SetTimer(self.hwnd, 1, 1000, None)
        msg = w.MSG()
        while u.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            u.TranslateMessage(ctypes.byref(msg))
            u.DispatchMessageW(ctypes.byref(msg))


# ---------------------------------------------------------------- Selbsttest (nur beim Bauen)

def selftest(path, tray):
    lines = [f"{APP} {VERSION} Selbsttest"]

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

    time.sleep(8)
    check("Taskleiste", tray_state)
    check("Datenverkehr", network)
    check("Autostart", autostart_switch)
    check("Bildgroessen", lambda: [len(icon_pixels(s, 3, 5)) == s * s * 4 or 1 / 0 for s in (16, 20, 24, 32)] and "ok")
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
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
