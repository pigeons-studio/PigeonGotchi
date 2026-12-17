<p align="center">
  <img src="soft/logo_preview.png" width="128" alt="PigeonGotchi - pigeon cherche le WiFi"/>
</p>

<h1 align="center">PigeonGotchi</h1>

<p align="center">
  Créature WiFi pentest pour LILYGO T-Display (ESP32 + ST7789 135×240)<br/>
  + soft de contrôle web local — design <a href="https://github.com/pigeons-studio/pigeons-da">PIGEONS DA</a>
</p>

---

## C'est quoi ?

Un oiseau numérique qui vit dans une carte **LILYGO T-Display** (clone ESP32 avec écran
tactile 135×240) : il capture l'air WiFi environnant, gagne de l'XP avec les handshakes
qu'il renouvelle, change d'humeur, et se pilote depuis un **soft web local** (Python +
navigateur) habillé de la DA PIGEONS STUDIO. Le pigeon doré pixel-art cligne des yeux,
sourit, dors… et l'alphabet As-Simt orne l'interface comme sur la carte.

## Fonctionnalités

| État | Fonction | Détail |
|---|---|---|
| ✅ | Créature persistante | XP / niveaux / humeurs / réseaux vus — sauvegardés en NVS (survivent aux reboots) |
| ✅ | Capture air PROMISC | Compteurs trames MGMT/DATA/CTRL/EAPOL en direct |
| ✅ | Buffer handshakes | 8 trames EAPOL conservées, export `.pcap` (DLT105) vers le disque |
| ✅ | Mode BRUIT | Spam d'AP ouvertes aux noms poétiques + noms BLE glyphés — **100 % manuel** (bouton ou appui long) |
| ✅ | Ciblage Wi-Fi | Clic sur une ligne dans le soft = CIBLE ; le BRUIT spamme alors des variantes de CE nom (`MonReseau_chant`…) |
| ✅ | Boutons physiques | Clic court = changer de page · appui long (≥800 ms) = action — détection par **interruptions matérielles** (aucun appui perdu même pendant un scan bloquant) |
| ✅ | Interface écran | Paysage 240×135, 4 pages (créature / liste WiFi / capture air / état), pigeon doré animé |
| 🔧 | FHS — forcer le handshake | Commande reçue et trame de déauth construite, mais l'injection radio échoue (`err=258`, ESP_ERR_NO_MEM) — investigation en cours (pause des scans pendant la rafale / variante d'interface) |
| 🔨 | Cassage hors-ligne | Export pcap opérationnel ; chaîne EAPOL→hccapx→hashcat `-m 2500` avec progression dans le soft = prochaine étape |

## Matériel & câblage

- Carte : clone type **LILYGO T-Display** — ESP32, ST7789 135×240, USB **CH9102** (16 MB flash)
- Écrans TFT : MOSI 19 · SCLK 18 · CS 5 · DC 16 · RST −1 · backlight **GPIO4**
- Boutons : **haut = GPIO35**, **bas = GPIO0** — actifs BAS, `INPUT_PULLUP`, lus par interruption
  (`CHANGE`, debounce 40 ms dans l'ISR horodatée via `esp_timer_get_time`).
  ⚠️ GPIO36 était un pin flottant sur ce carton → sauts de page fantômes ; abandonné.
- Le CH9102 peut refuser d'ouvrir le port (« port doesn't exist ») de façon intermittente :
  prédiction = relancer l'upload (la boucle de retry fait ça).

## Flasher le firmware

```bash
# PlatformIO (https://platformio.org) — toolchain espressif32@6.9.0, Arduino, C++17
cd firmware
pio run -e tdisplay -t upload          # adapter upload_port dans platformio.ini si besoin
```

- Partition : `huge_app` (BLE bluedroid + TFT = gros binaire ; flash 16 MB dispo)
- La clé NVS `"pwnagotchi"` est conservée entre versions : la créature garde sa progression.

## Le soft de contrôle (PC)

```bash
pip install -r soft/requirements.txt   # pyserial uniquement
# puis double-clic sur soft/Lancer_PigeonGotchi.bat, ou :
python soft/server.py COM7 8077        # port série + port HTTP
# ouvrir http://localhost:8077
```

- **Garde instance unique** : relancer le soft alors qu'il tourne déjà affiche un message
  clair au lieu de se battre pour le port série / le port HTTP.
- La page sert la DA depuis `soft/kit`, `soft/fonts`, `soft/assets` (copies du kit
  [pigeons-da](https://github.com/pigeons-studio/pigeons-da) — aucune dépendance Internet).
- `soft/sim.html` = simulateur d'écran interne (outil de vérification Tonton, pas une fonctionnalite utilisateur).

### API HTTP (127.0.0.1:8077)

| Route | Rôle |
|---|---|
| `/` | l'application (DA PIGEONS) |
| `/status` | instantané créature + 25 dernières lignes série |
| `/aps` | liste des accès vus (SSID, MAC, RSSI, canal, âge) — rafraîchit par `LIST` |
| `/hs`, `/hs/export` | handshakes en buffer / export `.pcap` |
| `/cmd?c=…` | commande vers la carte (GET **et** POST) |

### Protocole série (115200 bauds, lignes `\n`)

Commandes : `PING` `SCAN` `LIST` `STATUS` `SAVE` `RESET` `PET` `DUMPHS`
`SPMON`/`BRUIT` `SPMOFF` `PAGE0..3` `TGT:<mac>` `TGTOFF` `FHS:<mac>:<canal>`

Sorties : `ST:{json}` (toutes les 5 s), `APS:{json}`, `HS:n`, `HSF:i:rssi:hex`,
`OK:pong`, journaux `[pwn] …`.

## Wordlists & hashcat (non versionnés — trop lourds)

Le cassage hors-ligne visera `hashcat -m 2500` (WPA handshakes). À télécharger séparément :

- Wordlists SecLists : `Pwdb_top-1000000.txt`, `probable-v2_top-12000.txt`,
  `500-worst-passwords.txt`, `French-common-password-list-top-20000.txt`
  (depuis `raw.githubusercontent.com/danielmiessler/SecLists/master/Passwords/Common-Credentials/`)
- Hashcat 6.2.6+ : https://hashcat.net/hashcat/

## Feuille de route

1. 🔧 **FHS/deauth** : corriger l'injection (`err=258`) — pause des scans pendant la rafale,
   variante `WIFI_IF_AP`, journalisation par trame.
2. 🔨 **Chaîne de cassage visible** : parsing EAPOL → hccapx, lancement hashcat en arrière-plan,
   progression + mots de passe trouvés dans le soft.
3. 📡 **Capteur 5 GHz côté PC** : dongle USB mode monitor → même pipeline de capture/cassage
   (l'ESP32 reste limité à 2,4 GHz ; un handshake WPA se ressemble quelle que soit la bande).
4. 🎯 Ciblage BLE d'un appareil détecté (scan BLE sur la carte ou le PC).

## Structure du dépôt

```
firmware/          platformio.ini + src/main.cpp + include/pwn_glyphs.h
soft/              server.py · index.html · sim.html · lanceur .bat · kit DA servi en local
```

---

<p align="center">
  <sub>{cercle} {pigeon} {studio} — PIGEONS STUDIO</sub><br/>
  <sub>Identité visuelle : <a href="https://github.com/pigeons-studio/pigeons-da">pigeons-da</a></sub>
</p>
