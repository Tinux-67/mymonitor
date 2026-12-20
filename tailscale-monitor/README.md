# Tailscale Monitor

Een lokaal web-dashboard voor het monitoren en hardenen van je Tailscale-netwerk nodes. Draait op je Linux-laptop en geeft een overzicht van al je apparaten: laptop, VPS, Raspberry Pi 5, Home Assistant Green, Fairphone en iPad.

## Kenmerken

- **Live node overzicht** - Zie alle Tailscale nodes met status (online/offline), OS en IP-adressen
- **Hardening checks** - Automatische beveiligingscontroles voor Linux nodes:
  - SSH configuratie (root login, wachtwoord authenticatie, X11 forwarding)
  - Firewall status (UFW, nftables, iptables)
  - Automatische security updates
  - Fail2ban status
  - Openstaande poorten (detectie van risky poorten)
  - Schijfencryptie (LUKS)
  - SELinux/AppArmor status
- **Security score** - Elke node krijgt een score van 0-100 op basis van de checks
- **Dark theme** - Prettig voor de ogen bij nachtelijk beheer
- **Auto-refresh** - Dashboard ververst automatisch elke 30 seconden

## Installatie

### Vereisten

- Linux laptop met Tailscale geinstalleerd en ingelogd
- Python 3.10 of nieuwer
- Toegang tot de Tailscale CLI of lokale API

### Stappen

1. **Kloon of download dit project:**
   ```bash
   cd ~/tailscale-monitor
   ```

2. **Maak het startup script uitvoerbaar:**
   ```bash
   chmod +x run.sh
   ```

3. **Start de applicatie:**
   ```bash
   ./run.sh
   ```

   Dit script maakt automatisch een virtual environment aan en installeert de dependencies.

4. **Open je browser:**
   ```
   http://127.0.0.1:5000
   ```

## Gebruik als systeemservice (optioneel)

Om de monitor automatisch te laten starten bij boot:

1. **Kopieer de service file:**
   ```bash
   sudo cp tailscale-monitor.service /etc/systemd/system/
   ```

2. **Pas de service file aan** - vervang `YOUR_USERNAME` door je gebruikersnaam en pas het pad aan:
   ```bash
   sudo nano /etc/systemd/system/tailscale-monitor.service
   ```

3. **Activeer de service:**
   ```bash
   sudo systemctl daemon-reload
   sudo systemctl enable tailscale-monitor
   sudo systemctl start tailscale-monitor
   ```

4. **Controleer de status:**
   ```bash
   sudo systemctl status tailscale-monitor
   ```

## Project structuur

```
tailscale-monitor/
├── app.py                  # Flask hoofdapplicatie
├── tailscale.py            # Tailscale API/CLI client
├── checks.py               # Hardening checks logica
├── requirements.txt        # Python dependencies
├── run.sh                  # Startup script
├── tailscale-monitor.service  # Systemd service file
├── templates/
│   ├── dashboard.html      # Hoofdpagina
│   ├── node_detail.html    # Node detailpagina
│   └── 404.html            # Niet gevonden pagina
└── static/
    └── style.css           # Dark theme stylesheet
```

## API Endpoints

| Endpoint | Beschrijving |
|----------|--------------|
| `GET /` | Hoofdpagina met node overzicht |
| `GET /node/<id>` | Detailpagina voor een node |
| `GET /api/nodes` | JSON lijst van alle nodes |
| `GET /api/node/<id>/report` | JSON hardening rapport voor een node |
| `GET /api/status` | Algemene Tailscale status |

## Hardening Checks uitleg

### Linux nodes (laptop, VPS, Pi5, HA Green)

| Check | Ernst | Beschrijving |
|-------|-------|--------------|
| SSH Configuratie | Hoog | Controleert root login, wachtwoord auth en X11 forwarding |
| Firewall | Kritiek | Controleert of UFW/nftables/iptables actief is |
| Automatische Updates | Medium | Controleert unattended-upgrades of dnf-automatic |
| Fail2ban | Medium | Controleert bescherming tegen brute-force |
| Open Poorten | Medium | Detecteert risky poorten (FTP, Telnet, RDP, etc.) |
| Schijf Encryptie | Medium | Controleert LUKS encryptie |
| SELinux/AppArmor | Laag | Controleert Mandatory Access Control |

### Mobiele nodes (Fairphone, iPad)

Voor mobiele apparaten worden handmatige checks aanbevolen:
- OS updates
- Schermvergrendeling
- App permissies
- Tailscale key vervaldatum

##-Beveiliging

- De applicatie luistert **alleen op localhost** (127.0.0.1) en is niet vanaf het netwerk bereikbaar
- Geen authenticatie nodig omdat de app alleen lokaal draait
- Voert alleen lezende commando's uit (geen wijzigingen aan het systeem)

## Tips voor hardening

Gebaseerd op de check resultaten, hier zijn veelvoorkomende verbeteringen:

### SSH hardenen
```bash
sudo nano /etc/ssh/sshd_config
# Zet:
# PermitRootLogin no
# PasswordAuthentication no
# X11Forwarding no
sudo systemctl restart sshd
```

### Firewall activeren (UFW)
```bash
sudo apt install ufw
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow from 100.64.0.0/10 to any port 22  # SSH alleen via Tailscale
sudo ufw enable
```

### Fail2ban installeren
```bash
sudo apt install fail2ban
sudo systemctl enable --now fail2ban
```

### Automatische updates inschakelen
```bash
sudo apt install unattended-upgrades
sudo dpkg-reconfigure unattended-upgrades
```

## Licentie

MIT License - vrij te gebruiken en aan te passen voor persoonlijk gebruik.
