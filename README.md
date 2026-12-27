# IoT Mini PKI (Stufe 1)

Start: `docker compose up --build`
Erfolg: `docker compose logs -f backend` zeigt `devices/sensor-001/telemetry {...}`.
`provision` erzeugt Schlüssel und CSR ohne Netzwerk.
Zurücksetzen: `docker compose down -v`

Grenzen: nur `cacerts` und `simpleenroll`. Gerätezertifikat 24 h, ohne Erneuerung
(danach zurücksetzen). Broker- und Backend-Zertifikat 30 Tage. Das Einmal-Passwort
gilt 1 Stunde. Der Root-Key liegt nur im Volume `root-secret`. Nur für Lernzwecke.
