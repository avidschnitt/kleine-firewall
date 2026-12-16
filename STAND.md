# Stand

## HIER WEITERMACHEN

Zwei Windows-Programme in diesem Projekt:

- **Netzanzeige 1.2** (`netzanzeige.py`, 16.12.2026): zwei Balkenreihen in der Taskleiste (oben Out rosa, unten In blau).
  Neu: Klick auf das Symbol oeffnet darueber ein kleines Fenster mit grossen Balken und den Werten, zweiter Klick
  schliesst es. Es bleibt offen, bis wieder geklickt wird. Entwurf vom Nutzer freigegeben.
  1.2: Fenster war ihm viel zu gross -> halb so breit und hoch (154 x 42), Out/In und Zahlen fett,
  Pegel mit 7 statt 5 Gliedern bei gleicher Breite. Anhand der Bilder vom Nutzer bestaetigt ("perfekt so").
  Im Build auf Windows geprueft (oeffnen, schliessen, Doppelklick, Lage, Bild bei 100 und 150 %).
  Offen: vom Nutzer am eigenen PC noch nicht bestaetigt.
- **Kleine Firewall 2.10** als Release; im Code steht 3.0 (gleicher Stand), der Build dazu wurde abgebrochen.

Noch nicht gebaut: MCP-Schnittstelle fuer die Netzanzeige.

## Bauen

- Push auf GitHub baut und testet auf Windows (`.github/workflows/netzanzeige.yml`); nur auf `main` entsteht ein Release.
  Aenderungen deshalb zuerst auf einem eigenen Zweig pruefen. Versionsnummer: `VERSION` in `netzanzeige.py`.
- Der Selbsttest schreibt Bilder des Klick-Fensters als PNG in Textform ins Protokoll (Zeilen `BILD100`, `BILD150`).
- Die GitHub-Anmeldung auf dem Mac darf Dateien unter `.github/workflows` nicht aendern (Recht `workflow` fehlt).
