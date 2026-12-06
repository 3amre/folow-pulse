# FlowPulse — Bilingual Technical Interview Guide (EN / FR)

---

## 1. Three-Minute Interview Pitch (English)

> **Context & Problem (30s):**
> "In enterprise SOC environments, full packet capture (PCAP) is too expensive at 10–100 Gbps, so network security teams rely on NetFlow/IPFIX 5-tuple metadata. I built **FlowPulse**, a zero-dependency NetFlow/IPFIX anomaly and port-scan detection platform engineered entirely with Python 3's standard library, SQLite in WAL mode, and a custom SVG SOC dashboard."
>
> **Architecture & Data Pipeline (45s):**
> "At launch, `run.py` initializes `flowpulse.db`, seeds realistic baseline enterprise flows alongside synthetic attack bursts if empty, and starts a multi-threaded HTTP server (`server.py`). The frontend (`web/js/app.js`) renders two interactive custom SVG charts—a 24-bucket traffic timeline and an anomaly signal scatter plot—and exposes live filtering plus one-click simulation buttons (`POST /api/flows/simulate`) to test detections on demand."
>
> **Detection Math & Engineering Rigor (60s):**
> "Instead of relying solely on brittle static thresholds, `analyzer.py` combines four complementary statistical signals:
> 1. **Shannon Destination Port Entropy** $H(P) = -\sum p_i \log_2 p_i$ paired with unique port/IP fan-out and **SYN/RST ratio** to separate Nmap-style vertical/horizontal scans from legitimate multi-port proxies.
> 2. **Guarded Population Z-Scores** with minimum standard-deviation floors (`min_std`) on flow counts, byte volumes, and port fan-out to catch exfiltration spikes without dividing by zero on quiet subnets.
> 3. **C2 Periodic Beacon Detection** using the Inter-Arrival Time (IAT) Coefficient of Variation ($CV = \sigma_{\Delta t}/\mu_{\Delta t} \le 0.22$) plus payload-size consistency ($CV_{\text{bytes}} \le 0.45$), catching low-and-slow command-and-control callbacks that never trigger volume alerts.
> 4. **False-positive controls** such as NTP (`UDP/123`) exemptions, minimum byte gates (`250 KB`), and full-session payload penalties."
>
> **Verification & Scale Path (45s):**
> "I verified the math with a deterministic `--self-test` in `analyzer.py` asserting zero false positives on normal hosts while accurately flagging port scans, C2 beacons, and volume spikes. In production, the exact same feature extractor scales cleanly by replacing SQLite polling with a sliding-window stream processor (e.g., Kafka/Flink or BigQuery/PubSub) and EWMA per-subnet baselines."

---

## 2. Pitch d'entretien de 3 minutes (Français)

> **Contexte & Problématique (30s) :**
> « Dans un SOC d'entreprise, la capture complète de paquets (PCAP) est trop coûteuse à haut débit ; on exploite donc les métadonnées NetFlow/IPFIX (5-tuple, octets, paquets, flags TCP). J'ai conçu **FlowPulse**, une plateforme de détection d'anomalies NetFlow entièrement sans dépendances externes : uniquement la bibliothèque standard Python 3, SQLite en mode WAL, et une interface SOC en HTML5/CSS3/JS natif avec graphiques SVG sur mesure. »
>
> **Architecture & Flux de données (45s) :**
> « Au démarrage, `run.py` initialise `flowpulse.db`, génère un trafic de référence réaliste mêlé à des attaques synthétiques si la base est vide, et expose un serveur HTTP multi-thread (`server.py`). L'API REST (`/api/health`, `/api/flows`, `/api/flows/simulate`, `/api/anomalies`, `/api/analyze`) alimente un tableau de bord sombre doté d'une timeline SVG à 24 intervalles, d'un nuage de points signal/risque et de simulateurs d'attaques en un clic. »
>
> **Mathématiques de détection & Rigueur (60s) :**
> « Plutôt que de simples seuils statiques fragiles, `analyzer.py` croise quatre signaux statistiques :
> 1. **L'entropie de Shannon des ports de destination** $H(P) = -\sum p_i \log_2 p_i$ associée au fan-out et au **ratio SYN/RST** pour distinguer un scan Nmap d'un proxy légitime.
> 2. **Des z-scores de population bornés** par un plancher d'écart-type (`min_std`) afin de détecter les pics d'exfiltration sans faux positifs sur un réseau calme.
> 3. **La détection de balises C2 périodiques** par l'analyse des temps inter-arrivées (IAT) : un faible coefficient de variation ($CV = \sigma_{\Delta t}/\mu_{\Delta t} \le 0.22$) couplé à une taille de charge utile régulière ($CV_{\text{bytes}} \le 0.45$) identifie les callbacks furtifs à faible volume.
> 4. **Des mécanismes anti-faux positifs** : exemption du trafic NTP (`UDP/123`), seuil plancher de volume (`250 Ko`) et pénalité lorsque les paquets transportent un vrai payload applicatif. »
>
> **Vérification & Passage à l'échelle (45s) :**
> « Le moteur inclut un mode `--self-test` déterministe vérifiant l'absence de faux positifs sur les hôtes normaux et la détection exacte des 3 scénarios d'attaque. En production, cette logique d'extraction de caractéristiques se transpose directement sur un pipeline temps réel (Kafka/Flink ou BigQuery) avec des lignes de base EWMA par sous-réseau. »

---

## 3. High-Frequency Follow-Up Questions (EN / FR)

### Q1: Why use Shannon Entropy + SYN/RST ratio instead of just `unique_dst_ports > N`?
- **EN**: A busy NAT gateway, Kubernetes node, or web scraper can legitimately touch many ports, but it completes TCP handshakes (`SYN-ACK-PSH`) and carries high average bytes per packet. A scanner leaves high `syn_rst_ratio` (unanswered `SYN` or immediate `RST`) and tiny packets (`~60 B`), while Shannon entropy distinguishes uniform sweeping across 30 ports ($H \approx 4.9\text{ bits}$) from heavy traffic skewed toward 443/80 ($H < 1.5\text{ bits}$).
- **FR**: Une passerelle NAT ou un proxy légitime peut contacter beaucoup de ports, mais avec des sessions complètes et des paquets volumineux. Un scanner produit un `syn_rst_ratio` élevé (SYN sans réponse ou RST) et des paquets de ~60 octets ; l'entropie sépare un balayage uniforme ($H \approx 4,9\text{ bits}$) d'un trafic concentré sur HTTPS/HTTP ($H < 1,5\text{ bits}$).

### Q2: How do you handle jittered C2 beacons (e.g., Cobalt Strike sleep + 15% jitter)?
- **EN**: Real C2 frameworks add random jitter to evade fixed-interval rules. Instead of checking exact equality of $\Delta t$, FlowPulse measures the **Coefficient of Variation** ($CV = \sigma / \mu$). Even with $\pm 15\%$ uniform jitter, $CV$ stays around $0.08\text{–}0.12$, well under the $0.22$ threshold, whereas human browsing yields $CV > 0.8$.
- **FR**: Les frameworks C2 ajoutent du *jitter* pour contourner les règles à intervalle fixe. En mesurant le **coefficient de variation** ($CV = \sigma / \mu$), un *jitter* de $\pm 15\%$ donne un $CV \approx 0,08\text{–}0,12$ (sous notre seuil de $0,22$), là où la navigation humaine dépasse $0,8$.

### Q3: Why SQLite WAL mode with `ThreadingHTTPServer`?
- **EN**: `ThreadingHTTPServer` handles concurrent browser requests without blocking, while SQLite `PRAGMA journal_mode=WAL` allows concurrent reads (`/api/flows`, `/api/anomalies`) while `/api/flows/simulate` or `/api/analyze` writes under a `threading.Lock()`, preventing `database is locked` errors with zero external DB server.
- **FR**: `ThreadingHTTPServer` sert les requêtes en parallèle et le mode WAL de SQLite autorise des lectures concurrentes pendant qu'un verrou `threading.Lock()` sérialise les écritures d'analyse et de simulation, éliminant les erreurs de verrouillage sans serveur tiers.
