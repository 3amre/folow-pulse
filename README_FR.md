# FlowPulse — Plateforme de Détection d'Anomalies NetFlow / IPFIX et Scans de Ports (Zéro Dépendance)

FlowPulse est une plateforme autonome de télémétrie réseau et de sécurité SOC conçue exclusivement avec la **bibliothèque standard Python 3** et **HTML5 / CSS3 / JavaScript ES6+ natif** (graphiques SVG sur mesure, stockage SQLite local, aucun paquet externe ni CDN).

---

## 1. Vue d'ensemble de l'architecture

```text
+-------------------------------------------------------------------+
|  Tableau de bord SOC (web/index.html, css/style.css, js/app.js)   |
|  - Timeline SVG 24 intervalles (trafic normal vs rafales)         |
|  - Nuage de points SVG (intensité du signal vs score de risque)   |
|  - Table NetFlow filtrable & simulation d'attaques en un clic     |
+---------------------------------+---------------------------------+
                                  | HTTP / JSON (127.0.0.1:8081)
+---------------------------------v---------------------------------+
|  Serveur REST multi-thread & Simulateur (server.py)               |
|  - ThreadingHTTPServer + fichiers statiques                       |
|  - /api/health, /api/flows, /api/flows/simulate,                  |
|    /api/anomalies, /api/analyze                                   |
+---------------------------------+---------------------------------+
                                  |
+---------------------------------v---------------------------------+
|  Moteur statistique de détection d'anomalies (analyzer.py)        |
|  - Profilage par IP source et z-scores de population              |
|  - Entropie de Shannon des ports H(P) & ratio SYN/RST             |
|  - Coefficient de variation (CV) des intervalles de balises C2    |
+---------------------------------+---------------------------------+
                                  | sqlite3 (mode WAL)
+---------------------------------v---------------------------------+
|  Base SQLite locale (flowpulse.db)                                |
|  - Tables : flows, anomalies, analysis_runs                       |
+-------------------------------------------------------------------+
```

---

## 2. Démarrage rapide

```bash
# 1. Lancer la plateforme (initialise SQLite, génère des flux synthétiques réalistes si vide, lance l'analyse)
python3 run.py

# Options disponibles :
python3 run.py --port 8081 --reset

# 2. Ouvrir le tableau de bord SOC
# http://127.0.0.1:8081

# 3. Exécuter le test automatique déterministe du moteur d'analyse
python3 analyzer.py --self-test
```

---

## 3. Référence de l'API REST

| Méthode | Route | Description |
|---|---|---|
| `GET` | `/api/health` | État du service, uptime, version Python, chemin DB, compteurs et dernière exécution d'analyse. |
| `GET` | `/api/flows` | Flux NetFlow paginés + série temporelle à 24 intervalles (`timeline`) + répartition par protocole. Filtres : `src_ip`, `dst_ip`, `protocol`, `dst_port`, `label`, `search`, `limit`, `offset`. |
| `POST` | `/api/flows/simulate` | Injecte des rafales d'attaques synthétiques (`attack_type` : `port_scan` \| `c2_beacon` \| `volume_spike` \| `mixed`) et relance l'analyse si `auto_analyze` est actif. |
| `GET` | `/api/anomalies` | Liste des anomalies triées par `score DESC`, agrégats par sévérité/type et dernier enregistrement `analysis_runs`. |
| `POST` | `/api/analyze` | Recalcule les profils statistiques, z-scores, entropie, ratios SYN/RST et périodicité C2 sur tous les flux stockés. |

---

## 4. Modèles mathématiques et détection (`analyzer.py`)

1. **Entropie de Shannon des ports de destination ($H(P)$)**
   $$H(P) = -\sum_{i=1}^{k} p_i \log_2(p_i), \quad p_i = \frac{\text{count}(\text{dst\_port}_i)}{N}$$
   - Une entropie élevée ($\ge 3.0$ bits) combinée à un large éventail de ports ($\ge 12$ ports distincts) révèle une reconnaissance verticale ou horizontale.

2. **Ratio d'hygiène TCP SYN / RST**
   $$\text{syn\_rst\_ratio} = \frac{N_{\text{syn\_only}} + N_{\text{rst}}}{\max(N_{\text{tcp}}, 1)}$$
   - Mesure la proportion de connexions semi-ouvertes (`SYN` sans `ACK`) ou rejetées (`RST`), typiques des scans Nmap/Masscan.

3. **Z-scores avec plancher d'écart-type (`min_std`)**
   $$z = \frac{x - \mu}{\max(\sigma, \sigma_{\min})}$$
   - Appliqué au volume de flux ($\sigma_{\min} = 2.0$), aux octets ($\sigma_{\min} = 4096\text{ o}$) et aux ports distincts ($\sigma_{\min} = 2.0$) afin d'éviter la division par zéro et les alertes instables.

4. **Détection de balises C2 périodiques (variance des IAT)**
   - Pour chaque triplet `(src_ip, dst_ip, dst_port)` comptant $\ge 6$ flux, les temps inter-arrivées $\Delta t_j = t_{j+1} - t_j$ ($\Delta t_j \ge 0.5\text{ s}$) sont évalués via le coefficient de variation :
     $$CV = \frac{\sigma_{\Delta t}}{\mu_{\Delta t}}$$
   - Une alerte `C2_BEACON` est émise lorsque $3.0\text{ s} \le \mu_{\Delta t} \le 3600\text{ s}$, $CV \le 0.22$ et la régularité de taille de charge utile vérifie $CV_{\text{bytes}} \le 0.45$.

---

## 5. Réduction des faux positifs

- **Planchers de variance (`min_std`)** : évitent l'explosion des z-scores lorsque le sous-réseau observé est calme ou homogène.
- **Seuil plancher d'octets pour `VOLUME_SPIKE`** : impose `total_bytes >= 250 000` en plus de $z_{\text{bytes}} \ge 2.2$ pour filtrer les micro-pics bénins.
- **Pénalité sur sessions complètes (`avg_bytes_per_packet > 450` o et `syn_rst_ratio < 0.20`)** : réduit de 30 points le score des proxys ou crawlers légitimes qui finalisent leurs poignées de main TLS/HTTP.
- **Exemption NTP (`dst_port == 123`)** : ignore la synchronisation horaire périodique tant que la taille moyenne reste inférieure à 256 octets.
- **Pistes d'évolution en production** : intégration de listes blanches (scanners de vulnérabilités internes, load balancers) et remplacement des moyennes globales par une ligne de base EWMA glissante sur 7 jours par sous-réseau.
