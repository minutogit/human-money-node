# HMNN v2+ — Architektur-Blueprint & Verifikations-Dossier (Zellen- & Verbund-Modell)

> **Status:** Konvergierter & stressgetesteter Ziel-Blueprint — **Zellen- & Verbund-Modell** (Stand **2026-12-14**; kanonische Ziel- und Schnittstellen-Spezifikation im `human-money-node`-Repository; das Repo bleibt bis zum Erreichen des Reaktivierungs-Gates unter `NODE-004` eingefroren).  
> **Verbindlicher ADR:** HuMoCo Meta-Repo `docs/adrs/001-layer2-anchor-extensibility-hmnn.md`  
> **Abgrenzung zu `v1.0` (`Core`, `Proto`, `Sync`, `App`):** Layer 1 (`Voucher.layer2_anchor`), die gehärteten Core-Grundregeln (Meta-Repo `docs/plans/CORE_STABILITY_SPEC.md`), das `701B LockEntry`-Format in `humoco-proto`, `SyncLocksLaw2.tla` sowie der vereinfachte `v1.0`-Sync-Lock-Stand (**strikt `N = 1`** fester Schutz-Server pro Gutschein) bleiben zu **100 % unverändert**.

---

## 1. Strategische Einordnung: 3-Stufen-Plan & Kernprinzip

### 1.1 Stufenplan (`Phase 1 → Phase 1.5 → Phase 2`)

```mermaid
flowchart LR
    P1["Phase 1 (Launch v1.0)<br>Statische Sync-Locks (strikt N = 1)<br>PHP-Webspace + Rust"] --> P15["Phase 1.5 (Zero-Daemon)<br>ADR-08/ADR-10 Hub-Empfehlungen<br>+ 0-RTT-Offline-Kasse"]
    P15 --> P2["Phase 2 (HMNN v2+)<br>Zellen- & Verbund-Netzwerk<br>Global-1 + offene Parallel-Zellen"]
```

1. **Phase 1 (Launch `v1.0` — produktiv):** Statische, schlüsselverankerte `humoco-sync` Sync-Locks mit **strikt `N = 1`** (genau ein kooperativer Schutz-Server pro Gutschein, PHP-Webspace oder Rust-Daemon) bilden den sofort startbaren, leicht erklärbaren Boden für Vereine, Tauschringe und Regionen ohne Betreiber-Koordination. **Ehrliche Grenze:** `N = 1` verhindert keine vorab abgesprochene Kollusion zwischen Betreiber und Doppelausgeber, enttarnt Lügen und Betrug aber **im Nachhinein** beweisbar per `EquivocationProof` (Server) und Layer-1-SST V5 (Doppelausgeber); bei kurzen Server-Ausfällen läuft der Alltag normal auf Offline-Gelb weiter.
2. **Phase 1.5 (Zero-Daemon-Zwischenschritt):** Gegenseitige Empfehlungs-Siegel zwischen regionalen `humoco-sync`-Servern auf Basis bestehender `ADR-08`/`ADR-10`-Primitive sowie **0-RTT-Offline-Kassen-Grün**: Auf 100 % unveränderten `v1.0`-Sync-Servern bettet der Zahlungs-QR der Offline-Kasse eine frische `32B`-`recipient_nonce` ein, sodass das Käufer-Handy gültige `LockReceipt`s vorab abrufen und mitführen kann. Das lässt organisch die nötige Betreiber-Basis für Phase 2 wachsen.
3. **Phase 2 (HMNN v2+ Zellen- & Verbund-Netzwerk):** Sobald echte Nachfrage nach weltweitem Handel unter völlig Fremden, höheren Beträgen mit Mehrserver-Ausfallsicherheit und mindestens `10–25` unabhängige, erprobte Betreiber vorhanden sind. Im Simple Mode der App bietet eine internationale Standard-Zelle (*„Global-1“*, die Betreiber nahtlos über Epochen hinweg ersetzt) das gewünschte **„ein weltweiter Notar“-Erlebnis**, während im Hintergrund das offene **Zellen- & Verbund-Modell** Monopolbildung, Zensur und Kapazitätsgrenzen abfängt.

> [!IMPORTANT]
> **Kein Rang-1-/Rang-2-Fallback:** Jeder Gutschein verankert im unveränderlichen Kern eindeutig **entweder** einen `humoco-sync`-Schutz-Server (`HUMOCO_ANCHOR_MANIFEST_V1\0`) **oder** genau eine HMNN-Sperr-Zelle (`HUMOCO_HMNN_ANCHOR_V1\0`) – niemals einen Fallback von einem Sync-Server auf *Global-1*. Bei einem kurzzeitigen 5-Sekunden-Netzblock auf einen Server könnte ein Angreifer sonst denselben Schein einmal über den Sync-Server und gleichzeitig über die Ausweich-Zelle zweimal auf **Grün** ausgeben. Höchste Instanz über beiden bleibt immer Layer 1 + SST V5.

### 1.2 Kernprinzip: Data Plane vs. Control Plane (*FastPay / Byzantine Consistent Broadcast*)

Das Verhindern von Doppelausgaben bei einem Eigentümer-signierten Gutschein hat **Consensus Number 1**: Sobald die zuständige Server-Zelle (`Roster_E`) bekannt ist, benötigt eine Sperre **1 RTT** über reguläres HTTPS – ohne globale Transaktionsreihenfolge, ohne Blockchain und ohne Konsens zwischen Servern im Normalbetrieb (bei Betrug enttarnt Layer-1-SST V5 den Absender zusätzlich autonom).

Die gesamte Komplexität des eingefrorenen `human-money-node` v1 (über 33 Dokumente, 115 Invarianten, ~57.900 LoC) entstand nicht durch das Locking selbst, sondern durch drei unnötig fragile **Control-Plane-Mechanismen**:
1. winzige Zufalls-Komitees (`14/20`) auf `65.536` offline grindbaren Fächern,
2. subjektive F2F-Gossip-Teilnehmerlisten ohne Kaltstart-Barriere nach Neustarts,
3. dreistufige Insel-Konflikt-Merges (`PROVISIONAL` + `min(H_canon)`) ohne historische Quoren.

---

## 2. Empirische Belege & Skalierungs-Physik

### 2.1 Warum das alte `20/14/6` auf `65.536` Shards mathematisch scheitert

Exakte `math.comb`-Hypergeometrie für `K = 20, Q = 14, S = 65.536`:

| Angreifer $\alpha$ | Netzgröße $N$ | Böse $M$ | Einzel-Shard $P_1(X \ge 8)$ ($d=0$) | Erwartete gekaperte Shards ($d=0$) | Chance $\ge 1$ gekaperter Shard | Einzel-Shard $P_1(X \ge 7)$ ($d=1$) | Erwartete gekaperte Shards ($d=1$) |
|---:|---:|---:|---:|---:|---:|---:|---:|
| **5 %** | 50 | 2 | `0.000e+00` | 0,0 | 0,00 % | `0.000e+00` | 0,0 |
| **5 %** | 300 | 15 | `4.209e-07` | 0,0 | 2,72 % | `8.962e-06` | 0,6 |
| **5 %** | 1.000 | 50 | `1.768e-06` | 0,1 | **10,94 %** | `2.410e-05` | **1,6** |
| **10 %** | 100 | 10 | `2.378e-05` | **1,6** | **78,96 %** | `3.917e-04` | **25,7** |
| **10 %** | 1.000 | 100 | `3.468e-04` | **22,7** | **100,00 %** | `2.111e-03` | **138,4** |
| **20 %** | 50 | 10 | `5.843e-03` | **382,9** | **100,00 %** | `3.648e-02` | **2.390,9** |
| **20 %** | 100 | 20 | `1.809e-02` | **1.185,6** | **100,00 %** | `6.367e-02` | **4.172,6** |

* **Monotonie-Umkehr:** Größeres $N$ bei festem $\alpha$ verschlechtert die Komitee-Stichprobe in Richtung Binomial-Limit. Ein Ersteller findet offline in `< 10 ms` per `anchor_id`-Grinding gekaperte Fächer.
* **Liveness-Klippe bei zu hohen Quoren (`Q/K ≈ 0,80`):** Unter realistischer kombinierter Nichtverfügbarkeit ($p_{\text{unavail}} = \alpha_{\text{byz}} + \beta_{\text{offline}} = 10\,\% + 10\,\%$) blockieren bei `(48, 38)` bereits **`36,07 %`** aller Shards und bei `(100, 80)` **`44,05 %`**. Das optimale Verhältnis liegt bei `Q/K ≈ 0,63–0,67`.
* **Deterministisches Full-Mesh pro Zelle (`S = 1, N == K <= 64`, Zielgröße `10–25`):** Ohne Sub-Sampling existiert **0 Grinding-Fläche** und **0 Sampling-Varianz** (`P_fail = 0` deterministisch für alle $f_{\text{byz}} \le 2Q - N - 1 - d$ und `P_stall = 0` für alle Ausfälle $\le N - Q$). Beispiele:
  * **`N = 10, Q = 7`:** verträgt bis zu `3` gleichzeitige Byzantiner / Ausfälle; `CommitQc` ~`0,46 KB`.
  * **`N = 20, Q = 14`:** verträgt bis zu `6` gleichzeitige Byzantiner / Ausfälle; `CommitQc` ~`0,90 KB`, batch-verifiziert in `< 0,7 ms`.
  * **`N = 64, Q = 43` (Protokoll-Deckel):** verträgt bis zu `21` gleichzeitige Byzantiner / Ausfälle; `CommitQc` ~`2,8 KB`, batch-verifiziert in `< 2 ms` mit reinem Ed25519.

### 2.2 Hardware-Physik & Skalierungs-Flaschenhals von `S = 1` (`701B LockEntry` + `~104B` RAM-Index)

| Last-Szenario | TPS (bei `S = 1`) | Bandbreite 1-RTT | Disk (`701 B` + Index) | RAM-Index (`104 B`) | Ed25519 CPU | Voll-Snapshot (nur neue Zellen-Beitritte) |
|---|---:|---:|---:|---:|---:|---:|
| **Frühphase** (10 TPS, 1M aktive Locks) | 10 | **0,06 Mbps** | **~0,80 GB** | **0,10 GB** | 0,00 Kerne | 701 MB |
| **Regional** (100 TPS, 10M aktive Locks) | 100 | **0,64 Mbps** | **~8,0 GB** | **1,04 GB** | 0,01 Kerne | 7,01 GB |
| **National / Spitzenlast** (1.000 TPS Peak, 50M aktive Locks) | 1.000 | **6,38 Mbps** | **~40 GB** | **5,20 GB** | 0,13 Kerne | 35,05 GB |
| **Dauerlast-Obergrenze einer Zelle** (1.000 TPS dauerhaft, 1 Jahr = ~31,5 Mrd. Einträge) | 1.000 (Dauer) | **~11 Mbps** (inkl. HTTP/Quittung) | **~25 TB / Jahr** (701 B + Index) | SSD-/Prefix-Index statt Voll-RAM | < 1 Kern | **~5,5–7 Std.** bei 10 Gbit/s *(Richtwert für neue Parallel-Zelle ab **10–30 TB** bzw. **300–1.000 TPS Dauerlast**)* |

* **Wahrer Kapazitäts-Flaschenhals einer High-End-Zelle (20–40 Server):** Nicht CPU oder Bandbreite (`1.000 TPS` $\approx 11\text{ Mbit/s}$; Spitzenlasten auf starker Hardware `20.000–50.000 TPS`), sondern **Speicher über die mehrjährige Laufzeit** sowie die **Erst-Kopie-Dauer für neu beitretende Betreiber** (~5,5–7 Std. pro ~25 TB bei 10 Gbit/s).
* **Ehrliche Einordnung Live-Shard-Splitting vs. Parallele Zellen („Autobahn-Prinzip“):** Bei großen Hälften (`2 × 50` oder `2 × 100` Server) wäre der alte Grinding-Angriff mathematisch praktisch irrelevant (`< 0,01 %` bei $\le 20\,\%$ Bösen). Der entscheidende Grund für **parallele Zellen** ist **KISS**: 0 Zeilen Live-Split-Code, kompakte mobile Quittungen, handhabbare `10–25`er-Governance je Zelle, und 0 Extra-Bytes im Gutschein (`network_id` ist ohnehin 32 Byte).

### 2.3 F2F-Gossip-Simulation (`N = 200 / 500`, `k = 12`, `10 %` Byzantiner, `5–10 %` Churn)

| Netz & Regime | Alle Händlerpaare (`ALL`) | Online beim Checkout (`ONLINE_NOW`, evtl. nach Neustart) | Durchgehend 6h warm (`WARM_6H`) |
|---|---|---|---|
| **N=200, 5 % Churn — R1 (3h15m, 1-HB)** | `P(d>=2) = 19,95 %` (`p95=14`) | **`P(d>=2) = 11,71 %` (`p95=8`)** | **`0,00 %`** (`max=1`) |
| **N=500, 10 % Churn — R1 (3h15m, 1-HB)** | `P(d>=2) = 38,08 %` (`p95=19`) | **`P(d>=2) = 24,91 %` (`p95=12`)** | **`0,00 %`** (`max=1`) |
| **R3 (`Roster_E` Checkpoint)** | **`0,00 %`** (`max=0`) | **`0,00 %`** (`max=0`) | **`0,00 %`** (`max=0`) |

Erkenntnis: Das eigentliche Problem von Push-Gossip ohne explizite Checkpoint-Liste sind **kalte Teilansichten nach Neustarts (`11,7–24,9 %`)** — mit einem groben `Roster_E` ist `d = 0` garantiert.

### 2.4 Erschöpfende Zustandsraum-Prüfung (`K = 7, Q = 5, f = 2`, 9 Nodes, Symmetrie-Reduktion)

| Lauf / Variante | Zustände | Übergänge | `Inv_NoFinalOverride` | `Inv_HonestFinalWinnerNeverBricked` | `Live_HandoffConverges` |
|---|---:|---:|---|---|---|
| **Run 0: Ideales H3-Protokoll** (`First-Write-Wins` + `EpochFrozenSnapshot` + `QC_E`-Heilung + strikte Speicher-Isolation `slotE` / `slotE1`) | **45.967** | **607.738** | ✅ **PASS** | ✅ **PASS** | ✅ **PASS** |
| **Run 1: `calib_sticky_conflicted`** (klebriges `CONFLICTED` ohne `QC_E`-Heilung) | 369.685 | 4.462.929 | ❌ **FAIL** (13 Schr.) | ❌ **FAIL** (**7 Schr.** — *Käufer-Gutschein gebrickt!*) | ✅ PASS |
| **Run 2: `calib_missing_barrier`** (Aktivierung vor `EpochFrozenSnapshot(E)`) | 1.421.316 | 34.822.890 | ❌ **FAIL** (**9 Schr.**) | ✅ PASS | ✅ PASS |
| **Run 3: `calib_majority_merge`** (`min(H)` / Mehrheits-Merge) | 49.493 | 617.992 | ❌ **FAIL** (**12 Schr.**) | ✅ PASS | ✅ PASS |
| **Run 4: `calib_eclipse_self`** (Leere Selbst-Aktivierung ohne Zeugen) | 105.542 | 1.126.858 | ❌ **FAIL** (**14 Schr.**) | ✅ PASS | ✅ PASS |

*(Ohne getrennte `slotE`/`slotE1`-Isolation fand der Prüfer in Run 0 in 2,04 s ein 13-Schritte-Gegenbeispiel durch späte Epoche-`E+1`-Schreiboperationen auf unbeschriebenen `E`-Slots.)*

---

## 3. Die 5 Bausteine des Zellen- & Verbund-Modells (A–E)

### 3.1 Baustein A — Die einzelne Zelle (Gründung, Größe, Schlüssel-, Lebenszyklus- & Schwund-Schutz)

* **Dezentrale Zellen-ID (`Cell-ID` / `network_id`):**  
  32-Byte-SHA-256-Hash der Gründungs-Urkunde `(Gründungs-Domain-Tag, Start-Schlüssel, Zeitstempel, Zufalls-Nonce)`. Keine zentrale Vergabestelle; technisch komplett organisations-neutral (funktioniert identisch für genossenschaftliche/öffentliche Vereine wie für zensurresistente Einzelpersonen-Gruppen).
* **Eine einzige `2/3`-Regel ab `N = 1` & korrigierte BFT-Startgrößen (ohne Gründer-Ausnahme):**  
  Für jede Größe gilt einheitlich $Q = \lfloor 2N / 3 \rfloor + 1$ für $N \ge 3$ (`1/1`, `2/2`, `3/3`, `3/4`, `4/5`, `5/7`, …, `43/64`).  
  *(Wichtige Trennung zu Phase 1: In `humoco-sync` v1.0 existiert bewusst ausschließlich der kooperative Einzelserver `N = 1` — jede Mehrserver-Ausfallsicherheit gehört ausschließlich in HMNN v2. Für HMNN-BFT mit `99 %` Einzel-Uptime gelten bei unabhängigen Ausfällen folgende reale Verfügbarkeiten:)*

| Zellengröße (`N`, `Q`) | Erlaubte Ausfälle | Max. Byzantiner ($f_{\text{byz}}$) | Erwarteter Ausfall/Jahr (`99 %` Uptime) | Einordnung |
|---|---:|---:|---:|---|
| **`N = 1..2`** (`1/1`, `2/2`) | `0` | `0` | `3,65–7,26 Tage` | Nur Labor-/Bootstrap-Zwischenschritt beim Wachsen |
| **`N = 3`** (`3/3`) | **`0`** | `0` | **`~10,8 Tage/Jahr`** | **Für HMNN-Start ungeeignet** (jeder Einzel-Neustart stoppt die Zelle!) |
| **`N = 4`** (`3/4`) | **`1`** | **`1`** | **`~5,2 Std./Jahr`** | **Empfohlenes Minimum für Freundes-/Start-Zellen** |
| **`N = 5`** (`4/5`) | `1` | `1` | `~8,6 Std./Jahr` | Schlechter als `N = 4` (mehr Server bei weiterhin nur `1` erlaubtem Ausfall) |
| **`N = 7`** (`5/7`) | **`2`** | **`2`** | **`~17,9 Min./Jahr`** | **Empfohlenes Produktiv-Minimum & fremdes Kassen-Grün** (geplante Wartung + 1 Ausfall ohne Stillstand) |
| **`N = 10`** (`7/10`) | `3` | `3` | `~1,1 Min./Jahr` | Hohe Resilienz |
| **`N = 19..25`** | `6..8` | `6..8` | **Millisekunden** | Zielkorridor großer Produktiv-Zellen (`10–25`, max. `~30`; harter Deckel `<= 64`) |

  Jeder Wechsel erzeugt eine lückenlose, lokal prüfbare Beweiskette `Roster_0 -> Roster_1 -> ... -> Roster_E` (~`3 KB` pro Epoche).
* **Gesunde Zielgröße statt Freiwilligen-Falle:**  
  Zielgröße einer Zelle sind **10–25 (max. ~30) unabhängige Betreiber** statt `49–64` Hobby-Freiwillige (vermeidet Abstimmungs-Müdigkeit, stilles Abnicken durch 2–3 Haupt-Organisatoren und das Umkippen unter die `2/3`-Marke durch Freiwilligen-Schwund). Der harte Protokoll-Deckel bleibt bei **`N == K <= 64`**.
* **Pflicht-Felder in `Roster_E` (`roster_valid_until`, `cell_mode`, `key_suite`, `protocol_version`):**
  * **`roster_valid_until` (`<= issued_at + 180d`):** Kalt von `>= Q` `gov_sk`s signiertes Ablaufdatum der Betreiber-Liste. Heiße `RosterHeartbeat`s dürfen `signed_roster_ts` **niemals** über `roster_valid_until` hinaus verlängern.
  * **`cell_mode` (`Active` | `Draining { drain_until_quarter }`):** Im Modus `Draining` lehnen ehrliche Server neue `depth == 0`-Einträge hart ab (`HTTP 410 cell_draining`), bedienen laufende Gutscheine bis `drain_until_quarter_end + 31d` regulär auf **Grün** und gehen danach geordnet in `Retired` über (kein endloses Hinauszögern der Abschaltung durch alte Clients).
  * **`key_suite: u8` (`1 = Ed25519`):** 1-Byte-Post-Quanten-Reserve auf `RosterCheckpoint`, `2/3`-Empfehlungs-Zertifikaten und `FederationDirectory` (ermöglicht in den 2030ern ein In-Place-Upgrade z. B. auf `2 = Hybrid Ed25519 + ML-DSA-44`, ohne die `network_id` zu verlieren; Layer-1-`SHA-256` und `XChaCha20-Poly1305` sind bereits PQ-sicher, neue Gutscheine wechseln bei Bedarf auf `HUMOCO_HMNN_ANCHOR_V2\0`).
* **Korrigierte Änderungs-, Abkühl-, Schlüssel- & Notfall-Regeln:**
  1. **Wachstums-Fix für kleine Zellen:** Pro Epoche darf mindestens `1` Wechsel stattfinden (`max(1, min(4, floor((K - 1) / 3)))`), damit Zellen der Größe `1..3` organisch wachsen können.
  2. **Getrennter Entfern-/Hinzufüge-Deckel + Abkühlzeit-Ausnahmen:** Das Entfernen nachweislich toter Server darf etwas großzügiger gedeckelt sein als das Hinzufügen neuer Server (weiterhin gedeckelt auf `<= floor((K - 1) / 3)` je Epoche). **Schutz gegen Nacht-und-Nebel-Putsch & DDoS-Rauswurf:** Reguläre Rauswürfe erfordern eine vorherige öffentliche Ankündigungs-/Abkühlzeit als **öffentliches Einspruchsfenster** (kein einzelnes Dauer-Veto!), sodass kurz per DDoS gestörte ehrliche Betreiber rechtzeitig per Cold-Key widersprechen können. **`EquivocationProof`-gestützte oder freiwillige Entfernungen sind von der Abkühlzeit ausgenommen.**
  3. **Strikte Hot-/Cold-Key-Trennung, `HotKeyRevocation` & `SwapGovKey`:**
     * Heißer Alltags-Sperrschlüssel (`lock_sk`) strikt getrennt vom kalten Offline-Abstimmungs-Schlüssel (`gov_sk`). Ein gehackter VPS kapert niemals die Betreiber-Liste.
     * **`HotKeyRevocation` (Sofort-Not-Aus):** 1-Signatur-Nachricht des betroffenen Betreibers mit seinem kalten `gov_sk` (`Sign(my_gov_sk, "HUMOCO_HOT_KEY_REVOKE_V1" || network_id || epoch_id || my_lock_pub)`) mit **0 Abkühlzeit** und ohne Peer-Abstimmung → alle Server sperren diesen `lock_pub` sofort für neue Quittungen, Heartbeats und ungenutzte `AccessPass`es; der Ersatz-`lock_pub_new` aktiviert erst nach dem nächsten `EpochFrozenSnapshot(E)` ohne Mitglieder-Churn.
     * **`SwapGovKey`:** In-Place-Tausch eines `gov_pub` in `Roster_{E+1}` (freiwillig mit `old_gov_sk` ohne Abkühlzeit/Churn; bei Schlüsselverlust über `>= Q` andere `gov_sk`s + Pflicht-Abkühlzeit/Veto).
  4. **Automatisches `RosterHeartbeat` (mit heißen Schlüsseln):** Unveränderte, gesunde Zellen verlängern `signed_roster_ts` für `H4` automatisch, indem mindestens `Q` aktive Server ein leichtgewichtiges `RosterHeartbeat` mit ihrem **heißen `lock_sk`** signieren. Ehrliche Server lehnen Heartbeats mit `ts > local_utc + max_clock_skew` oder `ts > roster_valid_until` ab und speichern sie nicht. So löst Abstimmungs-Müdigkeit innerhalb der 180-Tage-Frist nie `roster_stalled` aus, während echte Ausfälle `> 1/3` zuverlässig erkannt werden und ein objektiver Uptime-Messwert entsteht.
  5. **Domain-/Hoster-Umzug ohne Listen-Wechsel:** `HUMOCO-LOCK-DELEGATE-V1` für HMNN-Zellen wird vom **`gov_sk`** signiert und **von allen `N` Zellen-Nachbarn in `GET /v1/roster/latest` mitausgeliefert** – funktioniert auch bei plötzlichem Verlust der alten Domain und verbraucht keinen Änderungs-Platz.
* **Konkreter Gründungs- & Betriebs-Workflow:**
  1. Server #1 erzeugt kalten `gov_sk`, heißen `lock_sk` und Gründungs-Urkunde → feste `Cell-ID` (`network_id`) + `Roster_0`.
  2. Ein neuer Partner erstellt eigene Schlüssel und übermittelt eine kompakte „Betreiber-Visitenkarte“ (öffentliche Schlüssel + HTTPS-Endpunkt).
  3. Bestehende Betreiber (`>= 2/3`) signieren `Roster_{E+1}` offline per CLI-Werkzeug; ein rein informeller Sammel-Endpunkt auf den Servern zeigt transparent den Stand (`X von Y` Unterschriften + Rest-Abkühlzeit).
  4. Der neue Server zieht den Stand per HTTPS-Catch-up nach (`EpochFrozenSnapshot(E)`) und wird exakt zum Epochen-Stichtag stimmberechtigt.
  * **Betriebs-Disziplin & 3-Wellen-Updates:** Start idealerweise direkt mit **4 bis 7 befreundeten Initiativen/Vereinen** (die bereits `humoco-sync`-Einzelserver im Praxisbetrieb erprobt haben), gestreut über verschiedene Hoster und Länder. **Feste Wochentags-Wartungsfenster (`slot_index % 5`)**, striktes **Verbot von Auto-Updatern** und **3-Wellen-Ausrollung**: Welle 1 (`1–2` Canary-Server `48–72h`) → Welle 2 (`<= floor((N-1)/3)`) → Welle 3 (Rest). Minor-Versionen halten `redb` **rückwärtslesbar** (sofortiger Binary-Downgrade ohne Disk-Backup möglich); Protokoll-Änderungen erst über `protocol_version` in `Roster_{E+1}` zum Epochen-Wechsel.

### 3.2 Baustein B — Daten-Ebene, HTTPS-Catch-up, Handy-Turbo, Lebenszyklus & Read-Only-Status

* **100 % HTTPS-only & Zellen-Node-Einstiegs-Relay (ohne P2P-Gossip, 0 Änderungen in `humoco-sync`):**  
  Komplettes Server-zu-Server-P2P-Netz, QUIC-Mesh, Dunbar-Gossip und 728-LoC-`NetworkClock` entfallen ersatzlos (**~14.000 LoC gespart**). Ebenso entfällt jeder Weiterleiter in `humoco-sync` (null PHP-Webspace-Hürden, null SSRF-/Open-Proxy-Risiko).
  * **Kasse / Sperren — 1-Node-Einstiegs-Relay (`POST /v1/lock/quorum`):** Das Handy sendet den `701B LockEntry` über **1 einzige** HTTPS-Verbindung an **1 zufälligen Einstiegs-Node** aus der schnelleren Hälfte von `Roster_E`. Dieser prüft Signatur, `AccessPass`/PoW und lokale Konflikte **zuerst bei sich** (stoppt Spam sofort), gibt eine ggf. bereits gecachte `CommitQc` direkt ohne Nachbar-Aufruf zurück und verteilt gültige Einträge sonst über Rechenzentrums-HTTPS an die `N - 1` festen Nachbarn aus `Roster_E` (Single-Flight-Deduplizierung + globales Parallelitäts-Limit), sammelt `>= Q` Signaturen ein, cacht `CommitQc` und liefert sie gebündelt zurück. Antwortet der erste Einstiegs-Node nicht innerhalb von **`~400 ms`** mit einer gültigen `CommitQc`, fragt das Handy automatisch einen 2. (ggf. 3.) zufälligen Einstiegs-Node (`POST /v1/lock` bleibt als schlichter Einzel-Endpunkt darunter). **Niemals** verschiedene `anchor_id`s in einen gemeinsamen Aufruf bündeln — bei mehreren Gutscheinen wählt die App **je Gutschein einen anderen zufälligen Einstiegs-Node** (Anti-Korrelation & faire Lastverteilung).
  * **Hintergrund-Abgleich (Eclipse-Schutz):** Zum gelegentlichen Abrufen von `Roster_E`, Widerrufen (`HotKeyRevocation`), `ServerOffenderList` und `FederationDirectory` fragt die App immer **`2–3` zufällige Zellen-Nodes**, damit kein einzelner böser Node einen Widerruf oder ein neues Roster verschweigen kann.
* **Robustes HTTPS-Catch-up-Protokoll & externer VM-Rollback-Schutz:**
  * **Per-Peer-Cursor-Catch-up (`/v1/sync/delta`):** Weil im führerlosen FastPay-Betrieb Einträge in verschiedener Reihenfolge eintreffen, führt jeder Server ein monotones Eingangs-Log. Beim Catch-up nach intaktem Neustart fixiert der Server zu Beginn `target_seq` je Peer, fragt alle `N - 1` Peers parallel ab (`GET /v1/sync/delta?since_seq=...`) und wird aktiv, sobald `>= Q - 1` Peers fertig abgeglichen sind. Unbestätigte Einträge müssen ihren Zugangs-Nachweis (`AccessPass` / `Free`-PoW) mitbringen; Einträge mit gültiger `CommitQc` dürfen direkt übernommen werden.
  * **Externer VM-Rollback-Schutz (`H5`):** Jeder Server bettet seinen eigenen `(epoch_id, write_seq, signing_state_hash)` in `RosterHeartbeat` und Delta-Antworten ein. Bei **jedem Neustart** fragt er `>= Q - 1` Nachbarn nach dem höchsten dort bekannten eigenen Stempel → ein komplettes Hoster-VM-Snapshot-Restore (das `redb` + `SigningState` zusammen zurückdreht) wird sofort erkannt und triggert `Self-Freeze` statt eines versehentlichen `EquivocationProof`-Selbst-Banns. **Goldene Betriebsregel: Lock-Volume niemals aus einem Backup wiederherstellen!**
  * **Heißer `SnapshotEpoch` (monatlich oder bei Bedarf):** Entkoppelt von seltenen kalten `RosterSeq`-Wechseln läuft ein heiß signierter `EpochFrozenSnapshot` **monatlich oder gezielt bei Bedarf** (Rückkehr eines Knotens aus `Self-Freeze`, neuer Partnerbeitritt) — hält den Alltag ruhig und verhindert monatelange `Self-Freeze`-Aussperrungen.
* **`HmnnEquivocationProof` & `QC_E`-Heilung ohne falsche Banns:**  
  `HmnnEquivocationProof` (eigenständig in `humoco-proto/src/hmnn.rs`, da Sync-Lock `EquivocationProof` an `LockReceipt` gebunden ist) gilt strikt für zwei widersprüchliche `FirstWrite`-Quittungen desselben `lock_pub` mit identischer `(network_id, epoch_id, slot)`. Heilt ein Server innerhalb von Epoche `E` via `CommitQc_E`, liefert er ab sofort die gespeicherte `CommitQc_E` aus und **darf in derselben Epoche `E` niemals eine zweite `FirstWrite`-Quittung für einen anderen `entry_hash` unterschreiben** (neue eigene Quittung frühestens ab Epoche `E+1`).
* **Einheitliches Format, `0-RTT`-Offline-Kasse & Laufzeit-Optionen:**  
  Übernimmt `701B LockEntry`, `CausalOutputProof` (B1), AEAD, reines Ed25519 (`< 2 ms` Batch-Prüfung), `fdatasync` vor jeder Quittung sowie `EpochFrozenSnapshot(E)` + `slotE`/`slotE1` + `QC_E`-Heilung für **5–6 Jahre Gutschein-Laufzeit**.  
  * **`0-RTT`-Offline-Kassen-Grün:** Für HMNN v2+ reicht **1 Spitzen-Quittung (`Tip-Only CommitQc`, ~`0,5–0,9 KB`)** (plus bei Bedarf die kleine `Roster`-Header-Kette ~`3 KB`/Epoche). Automatisches Offline-`0-RTT`-Grün gilt strikt nur bei gültigem `roster_valid_until` und frischem lokalem Widerrufs-/`ServerOffenderList`-Stand (`<= 24–72h`), sonst ehrlich `Yellow`.
  * *(Optional dokumentierte Ultraleicht-Variante für `<= 2`-Jahres-Gutscheine: Frieren Gutscheine `Roster_{E_create}` fest, entfallen `EpochFrozenSnapshot`, `slotE`/`slotE1`, `QC_E`-Heilung und Gigabyte-Erstsync komplett (~300–450 LoC Kernlogik, `98,7–99,9 %` 2-Jahres-Überlebensrate bei `3–5 %` Schwund).)*
* **`roster_stalled` & 4-Akteure-Notfall-Handbuch bei Zellen-Tod:**  
  `roster_stalled` ist lesend (`HTTP 503`) und bei Rückkehr von `>= Q` Servern **wiederaufnehmbar**. Bei dauerhaftem Tod (`> 1/3` Betreiber dauerhaft weg):
  1. **Verbund:** widerruft die Empfehlung der toten Zelle umgehend;
  2. **Nutzer / Kasse:** Gutscheine laufen offline auf `Yellow` (0 € Verlust), hängendes Wechselgeld nutzt Core's bestehendes `abandon_dead_quorum_l2_intent`;
  3. **Gutschein-Ersteller:** können laufende Scheine freiwillig 1:1 gegen neue Scheine auf einer gesunden Zelle umtauschen;
  4. **Überlebende Server-Betreiber:** halten den Nur-Lesen-Endpunkt `30–90 Tage` lang für Beweis-Abrufe (`EquivocationProof` / `CommitQc`) offen.
* **Parallele Zellen („Autobahn-Prinzip“):**  
  Erreicht eine Zelle ~`10–30 TB` aktive Daten (bzw. ~`300–1.000 TPS` Dauerlast), startet eine neue Zelle daneben (*Global-2*, *Global-3*, …). Ein Verbund listet offene Spuren; die App wählt beim Erstellen strikt **zufällig per `CSPRNG`** (niemals „per Hash“, um Nutzer-Fingerabdrücke auszuschließen) eine davon aus.
* **Schlankes, rein lesendes Betreiber-Dashboard (`GET /v1/status` + CLI `status`) & ~50-LoC Push-Alarm:**  
  Genau **1 rein lesende JSON-Status-API** + schlichte CLI-Anzeige (keine schreibenden Browser-Buttons):
  * *Eigener Zustand:* `Cell-ID`, `cell_mode`, aktuelle Epoche, Modus (*Aktiv / Catch-up / `Self-Freeze` / `roster_stalled`*), Disk-Belegung, aktive Locks, letztes `fdatasync`.
  * *Nachbar-Server:* Online-Status, Catch-up-Sync-Stand, Latenz, letztes `RosterHeartbeat`, **Ausfall-Puffer-Ampel** bis zur `2/3`-Grenze.
  * *Governance & Gesundheit:* Laufende Beitritts-/Rauswurf-Vorschläge, gesammelte `gov_sk`-Unterschriften, Rest-Abkühlzeit, **`last_gov_sig_age`** (Warnung ab `180–365` Tagen gegen stilles Verrotten kalter Schlüssel).
  * *Abrechnung & Last:* Eingelöste `AccessPass`es, verursachte **Byte-Jahre** je Aussteller-Betreiber und Stufe (`Free` / `Friends` / `VIP`), gemessene Heartbeat-Uptime sowie optional **`live_ingress_ratio`** (nur für kommerzielle Modell-B-Zellen).
  * **Schlanker Push-Alarm (~50 LoC Webhook für Matrix / Signal / E-Mail):** Alarmiert aktiv bei 5 roten Ereignissen: (a) **jeder neue `Roster_{E+1}`-Vorschlag** (macht das Einspruchsfenster im Alltag wirksam), (b) Ausfall-Puffer `<= 1` über `Q`, (c) `Self-Freeze` / `roster_stalled`, (d) Disk `> 80 %`, (e) verpasstes Heartbeat / TLS-Ablauf `< 14d`.

### 3.3 Baustein C — 3-Tier-Zugang, `AccessPass`, Anti-Spam & unsichtbare Bäckerei-UX

* **`AccessPass` mit Handy-Schlüssel statt ungebundener Einzel-Briefmarken:**  
  Ungebundene Bearer-Tokens in `POST /lock` könnten von einem einzigen gehackten Zellen-Server oder Weiterleiter abgefangen und schneller für Müll eingelöst werden. Gleichzeitig brauchen Vereine/Händler schnellen Dauer-Zugang.  
  **Einheitliches Format (0 Byte Änderung am `701B LockEntry`, reines Ed25519):**
  ```text
  AccessPass = (network_id, issuer_pub, tier [Friends|VIP], pass_pub [32B],
                quota [u32, 1..N], max_retain_quarter, expires_at [grob Monat/Quartal, <= safe_now + 30..90d], issuer_sig)
  ```
  Beim Einlösen (`Genesis` oder `Continuation`) hängt das Handy eine 64-Byte-Signatur an:  
  `Sign(pass_sk, "HUMOCO_PASS_REDEEM_V1" || network_id || pass_pub || anchor_id [|| slot bei Continuation])`.
  * **Doppel-Vorteil mit 1 Primitiv:** (a) Schneller Dauer-Zugang / Abo-Pass (`quota = 100..1.000`, 0 Reibung), (b) hohe Privatsphäre über dasselbe Format mit `quota = 1` im stillen 5–10er-Vorab-Bündel im Hintergrund, (c) **100 % Schutz vor Ticket-Diebstahl unterwegs**, (d) strikt begrenzte Pass-Tabelle dank hartem `expires_at <= safe_now + 30..90d`.
* **Max. 1 Start-Eintrag (`depth == 0`) pro `anchor_id`:**  
  Server erzwingen explizit **höchstens 1 `depth == 0`-Eintrag je `anchor_id`**, `HmnnAnchorParams.network_id == local_network_id` sowie `retain_until_quarter <= pass.max_retain_quarter` (sonst könnte `creator_root_sk` bis zu `16.384` Start-Einträge unter einem einzelnen Pass anlegen).
* **4 feste Grenzen direkt in `Roster_E` (ersetzt altes 2.700-LoC-Thermometer):**
  1. `free_budget_per_hour`: **stündliches** `Free`-Budget in Byte-Jahren (`Tagesbudget / 24`, max. `2h` Übertrag) mit frischem Zeitstempel (`<= 15 Min.`, analog zu `compute_ticket_pow_hash` in `humoco-proto`) sowie engen `Free`-Grenzen (`<= 1 Jahr` Laufzeit, max. `2` Splits, max. `64` Einträge — per `AccessPass` jederzeit erweiterbar),
  2. `free_min_pow_bits`: Grund-Schwierigkeit für unregistrierte `Free`-Einträge,
  3. `friends_quota_per_month`: monatliches `Friends`-Kontingent je Betreiber in Byte-Jahren,
  4. **`vip_quota_per_month` (verpflichtend!):** harter monatlicher `VIP`-Deckel in Byte-Jahren je Betreiber gegen kompromittierte heiße Ticket-Schlüssel.
* **Zweistufiger Anti-Spam & Kassen-PoW-Deckel:**
  1. **Zellenweite 3-Stufen-Füllstands-Bremse für `Free`:** Auf Basis des gemeinsamen stündlichen Budgets kennen alle Server ohne Extra-Nachricht den Füllstand (`0–50 %` Grund-PoW, `50–80 %` `+2 Bit`, `80–100 %` `+4 Bit`, `100 %` Free-Spur für die laufende Stunde zu; `Friends` & `VIP` ungestört).
  2. **Lokale DDoS-Notbremse je Einzel-Server:** IP-Drossel + höheres lokales `min_pow_bits` per `HTTP 429`. Weil `pow_nonce` (`bytes[693..701]`) außerhalb von `LockEntry::entry_hash()` liegt, bleibt `CommitQc` 100 % kompatibel.
  3. **Strikte PoW-Trennung (`depth == 0` vs. Kasse):** **Kassen-PoW (`depth >= 1`) wird hart auf `<= 18–20 Bit` (`< 300 ms`) gedeckelt**; starke Bremsen (`22–24 Bit`, ~`1–2 s`) gelten streng nur bei `depth == 0`. Dazu definiert `humoco-proto/src/hmnn.rs` einen eigenen HMNN-PoW-Deckel (`> 16 Bit`), und Core hebt `MAX_CLIENT_POW_ITERS >= 4 * 2^max_bits` in Phase 2 entsprechend an.
* **Schlichte Byte-Jahre (`Einträge × Rest-Quartale`) + Inklusiv-Budget + unsichtbare Bäckerei-UX:**  
  Jede Start-Genehmigung deckt ein faires **Inklusiv-Budget** ab (z. B. `32–64` Weitergaben + `3` Splits pro Pfad → 99 % des Alltags gebührenfrei, reale 20-Server-Kosten < 1 Cent/Gutschein). Jenseits davon greift entweder eine kleine Rechen-Bremse (`<= 18–20 Bit`) oder ein optionales `Continuation`-Einlösen über einen `AccessPass` — **auch der Händler** darf bei `depth > 64` oder `split >= 4` im Hintergrund still einen Verlängerungs-Pass mitgeben.
* **Pfad-Split-Zähler statt gemeinsamem Gutschein-Limit (Griefing- UND Split-Bomben-Schutz):**  
  Nutzt `hasChange` (`change_pubkey_hash.is_some()` an Byte `170` im `701B LockEntry`) + `1 Byte` Pfad-Split-Zähler je Slot:
  * *Normale Weitergabe (`hasChange = 0`):* `0 s` Bremse bis Pfad-Tiefe `64` (darüber sanfte Bremse / `Continuation`).
  * *Splits pro Pfad (`hasChange = 1`):* Splits `1–3` mit `0 s` Bremse; ab Split `4` sanfte Bremse; **hartes Pfad-Limit bei `6–8` Splits** (`64–256` Zweige statt `> 1 Mio.` Einträge); danach bleiben Weitergabe & Einlösen immer erlaubt.
  * *Anker-Notbremse:* Großzügiges Sicherheits-Dach (`16.384` Einträge/Anker) ohne Einfluss auf ehrliche Mit-Besitzer.
  * *Unsichtbare Wallet-Logik:* Die App berechnet `path_split_count` lokal offline und wählt für Wechselgeld-Zahlungen automatisch Scheine mit den wenigsten Splits (hoch gesplittete für passendes Bezahlen/Einlösen).

### 3.4 Baustein D — Organisches Vertrauen, `FederationDirectory` & geschärfte Verbund-Leitplanken

* **Goldene Regel:** Gutscheine verankern **immer nur ihre eigene Sperr-Zelle**, niemals einen Dach-Verbund.
* **Dezentraler Erststart (`FederationDirectory`, `< 10 KB`, `GET /v1/directory`):**  
  Ein kleines `2/3`-signiertes Verzeichnis (mit `key_suite: u8`), ausgeliefert von **jedem** Zellen-Node (im Hintergrund von `2–3` zufälligen Nodes abgeglichen) sowie per QR übertragbar, liefert offene Spuren, `Roster_E`-Köpfe, Widerrufe und `ServerOffenderList` — ganz ohne zentralen `humoco.org`-Single-Point-of-Failure und ohne Änderungen an `humoco-sync`.
* **3 Vertrauens-Wellen (0 Server-zu-Server-Kopplung zwischen Zellen):** (1) gespiegeltes `FederationDirectory` / QR-Code → (2) bestehendes `humoco-wot` (`ADR-08` Vereins-Siegel) → (3) universelles `2/3`-Empfehlungs-Zertifikat.
* **Geschärftes `2/3`-Empfehlungs-Zertifikat für Zellen & Verbünde:**
  * Verbünde (technisch `2/3`-Zellen ohne eigene Sperr-Speicherung) signieren Empfehlungen, Widerrufe und eigene Roster (`roster_valid_until`, `key_suite: u8`) strikt mit **kalten `gov_sk`s**.
  * Inhalt: Aussteller-`Cell-ID` + `2/3`-Signatur über unveränderliche Ziel-`Cell-ID`, **`target_min_epoch_id: u32`**, **`target_min_n`**, Rolle (`Sperr-Zelle` | `Sync-Server` | `Verbund`), **strikt abnehmende `max_depth`** (`child.max_depth <= parent.max_depth - 1`; nur `role == Verbund` darf weiterempfehlen, Sperr-Zellen strikt `max_depth == 0`), kurzes Ablaufdatum (`30–60d` für automatisches `0-RTT`-Grün, sonst `3–6` Monate) und sofortiger `2/3`-Widerruf.
  * **Strikte Kassen-Regel:** Automatisches Fremden-Grün gilt ausschließlich für echte BFT-Sperr-Zellen (**`N >= 7`**, max. `1` Verbund-Sprung, zyklenfrei, freie Verbund-Wahl) — **niemals stilles Fremden-Grün für einen `N = 1`-`humoco-sync`-Server**. Und **`EquivocationProof` / `ServerOffenderList` sticht immer jede Empfehlung**.

### 3.5 Baustein E — Rechtssicheres Wirtschaftsmodell (strikt außerhalb des Sperr-Codes)

Die bisherige Idee eines grenzüberschreitenden 70/30-Clearing-Geldtopfs entfällt ersatzlos (anfällig für Preis-Dumping und juristisch hochproblematisch bzgl. BaFin/ZAG, EU-OSS-USt, e.V.-Gemeinnützigkeit und Buchhaltungsaufwand). Stattdessen gelten drei klare, rechtssichere Modelle außerhalb des blinden Kern-Protokolls:

* **Modell A — Vereins- & Start-Zellen (0 € Geldfluss zwischen Betreibern):**  
  Jeder Verein zahlt seinen eigenen `10–50 €`-Server selbst und erhält dafür `1/N` monatliches Byte-Jahre-Kontingent (`AccessPass`) für seine Mitglieder (finanziert lokal über Vereinsbeiträge, Spenden oder lokales Sync-Abo). **Null Clearing, null BaFin-/USt-/e.V.-Risiko.**
* **Modell B — Kommerzielle Welt-Zellen (Alleinverkäufer + feste B2B-Hosting-Rechnungen):**  
  Eine Genossenschaft oder GmbH verkauft nicht-einlösbare Prepaid-API-Kontingente im eigenen Namen (bzw. rechnet intern zu einem **festen Großhandels-Tarif je Byte-Jahr** statt `%` vom Verkaufspreis ab) und vergütet die Betreiber schlicht per quartalsweiser B2B-Hosting-Rechnung.  
  *(Spezielle Leitplanken nur für Modell-B-Großzellen: Laufzeit-Rücklage / Querfinanzierung durch Nachfolge-Spuren + geordnetes Schrumpfen `20 → 10 → 7` im `Draining`-Auslauf sowie `live_ingress_ratio` in `/v1/status` + `3–5` externe Stichproben-Prüfer gegen „Faule-Bot“-Betreiber.)*
* **Modell C — Zensurresistente Einzelpersonen-Zellen ohne Verein/Bank:**  
  Aufgeteilte Kombi-Zugangspakete direkt an die einzelnen Betreiber-Wallets (auch in HuMoCo-Gutscheinen) oder solidarische Grundlast-Deckung durch lokale Nutzer.

---

## 4. Die 5 aktualisierten Grundgesetze für HMNN v2+ (H1–H5)

1. **H1 — Strikte Trennung Data Plane / Control Plane (HTTPS-only, `N >= 4`/`7`, Hot/Cold):**  
   Zahlungs-Locks laufen konsensfrei in 1 RTT per HTTPS auf kanonischen `701 B LockEntry` (`humoco-proto`), komplett ohne P2P-QUIC-Gossip. Die Control Plane nutzt eine einheitliche `2/3`-Mehrheit (`Roster_E`, Start-Minimum `N >= 4`, Produktiv-/Fremden-Minimum `N >= 7`, Zielgröße `10–25`, Deckel `<= 64`, `d = 0`), `roster_valid_until <= 180d`, `cell_mode` (`Active | Draining`), `key_suite: u8`, Wachstum ab `N = 1` via `max(1, min(4, floor((K - 1) / 3)))`, getrennten Entfern-/Hinzufüge-Deckel inkl. Einspruchs-Abkühlzeit (ohne Wartezeit bei `EquivocationProof`/Freiwilligkeit), strikte Trennung von heißem `lock_sk` und kaltem `gov_sk` (`HotKeyRevocation` mit 0 Abkühlzeit, `SwapGovKey`) sowie automatisches `RosterHeartbeat` über `lock_sk`.
2. **H2 — Ungeteiltes `S = 1`, `AccessPass`, `66B HmnnAnchorParams` & Kassen-PoW-Deckel:**  
   Kein Sub-Sampling (`N == K <= 64`), kein Live-Shard-Splitting, keine BLS12-381-Signaturen; Skalierung über parallele `network_id`-Zellen (`10–30 TB`, `CSPRNG`-Auswahl). `HmnnAnchorParams` (`network_id [32B] || creator_root_pub [32B] || retain_until_quarter [2B]` unter `HUMOCO_HMNN_ANCHOR_V1\0`, PQ-Reserve `HUMOCO_HMNN_ANCHOR_V2\0`) nutzt `HUMOCO_ROOT_MIG_AUTH_V1` unverändert für `depth == 0` (max. `1` `depth == 0` pro `anchor_id`). `MAX_HMNN_RETENTION_QUARTERS <= current_quarter + 24`, handy-gebundene `AccessPass`es (`expires_at <= 30–90d`), stündliches `Free`-Budget, verpflichtendes `vip_quota_per_month`, schlichte Byte-Jahre mit Inklusiv-Budget, Kassen-PoW-Deckel `<= 18–20 Bit` sowie Pfad-Split-Zähler (`6–8` Splits/Pfad + Notbremse `16.384`) stoppen Spam ohne Griefing.
3. **H3 — `First-Write-Wins`, `HmnnEquivocationProof`-Schutz, monatlicher `SnapshotEpoch` & `0-RTT`-Kasse:**  
   Normalbetrieb strikt `First-Write-Wins`. Treffen auf einem un-QC'ten Slot zwei verschiedene gültige `LockEntry`s ein, geht der Slot deterministisch in `Conflict(min_entry, max_entry)` und blockiert Kindausgaben bis zur `CommitQc`-Heilung (außer bei `DualQcLocked`). Ein in Epoche `E` via `CommitQc_E` geheilter Server liefert nur `CommitQc_E` aus und unterschreibt in derselben Epoche `E` **niemals** eine zweite `FirstWrite`-Quittung für einen anderen `entry_hash` (`HmnnEquivocationProof`). Heiß signierte `EpochFrozenSnapshot(E)` laufen monatlich oder gezielt bei Bedarf (`slotE` / `slotE1` strikt getrennt); `Tip-Only CommitQc` + frischer Widerrufsstand ermöglichen `0-RTT`-Offline-Kassen-Grün.
4. **H4 — Entkoppelter Aufräum-Deckel, gedeckeltes Keepalive & wiederaufnehmbares `roster_stalled`:**  
   - **Aufräumen:** `min(local_utc, signed_roster_ts) > retain_until_quarter_end + 31d` (`RETENTION_PURGE_GRACE_SECS (30d) + max_clock_skew (1d)` — niemals Rückfall auf rohes `local_utc`).  
   - **Keepalive & Stall-Schreibsperre:** `RosterHeartbeat` (`>= Q` heiße `lock_sk`s) schiebt `signed_roster_ts` automatisch weiter, **jedoch maximal bis `roster_valid_until`** (und `ts <= local_utc + max_clock_skew`). Gilt `local_utc > signed_roster_ts + 2 * epoch_duration + max_clock_skew` oder `local_utc + max_clock_skew < signed_roster_ts`, geht der Node in `roster_stalled` (`HTTP 503` lesend, bei Rückkehr von `>= Q` Servern **wiederaufnehmbar**).
5. **H5 — `S = 1`-native Crash-/VM-Rollback-Festigkeit, `target_seq`-Catch-up & ehrliche Ökonomie-Grenze:**  
   `fdatasync` vor jeder `HmnnShardReceipt`-Ausgabe + atomarer `SigningState(write_seq, count, XOR)`-Check + **externer VM-Rollback-Stempel** `(epoch_id, write_seq, signing_state_hash)` in Heartbeats/Deltas, gegen `>= Q - 1` Nachbarn bei jedem Neustart geprüft (Goldene Regel: *Lock-Volume niemals aus Backup wiederherstellen!*). Intakte Neustarts nutzen paralleles `target_seq`-HTTPS-Catch-up; echte Rollbacks gehen in `Self-Freeze` bis zum nächsten `EpochFrozenSnapshot(E)`. Bei Vorsatz greifen SST V5 + `HmnnEquivocationProof` + WoT-Sozialhaftung.

---

## 5. Eingefrorener Alt-Code: KISS-Streichliste & gesicherter Bug-Speicher

### 5.1 Was gegenüber den 33 Alt-Dokumenten im `v1-archive`-Stand ersatzlos entfällt
* `PROVISIONAL` (`Class 1`, `N < 20`), `VerifiedInheritedCut`, `TABLE_PROVISIONAL_HMC_LOCKS` & `min(H_canon)`-Merge
* Komplexes 2.700-LoC-Netzwerk-Thermometer (24h/28d-Mediane, Q32-EMA-Sekanten-Slack, Whale-Brake, Pillar-2-Quota-Betrugsbeweise) — ersetzt durch schlichte Ganzzahl-Byte-Jahre + 4 feste `Roster_E`-Grenzen
* `65.536` Per-Output-Sharding & Live-Shard-Splitting (`S = 1 -> 4 -> 16`) sowie BLS12-381-Doppelsignatur-Pläne
* `LiveSlotOccupancy::Unoccupied`-Preflights (`NODE-003`) & 30s-Wallet-`T0`-Regel
* Unbegrenzter 25s-Einzel-Node-Freeze (`freeze_source_shard`), QUIC-P2P-Gossip-Overlay & doppelte R02/R03-Sync-Pfade
* Stündliche F2F-Presence-Heartbeats, 24h-Argon2d-Ticket-Mining, drei überlappende Präsenz-Uhren, 728-LoC-`NetworkClock`, 2.077-LoC-Web-UI-Schreib-Dashboard, grenzüberschreitender 70/30-Geldtopf & exakte Millisekunden-TTLs

### 5.2 Sechs am archivierten v1-Code verifizierte Alt-Bugs (nicht in HMNN v2+ übernehmen!)
1. `daemon.rs:1658-1661`: `total == 1 && remote.is_empty()` setzt den Shard bei Eclipse selbst auf `Ready` (verletzt `DEC-057`).
2. `daemon.rs:2304` (R03): `max_class.max(class)` erlaubt einem einzigen byzantinischen Peer eine Class-2-Eskalation ohne Support-Digest-Prüfung.
3. `install.rs:333-336`: Abbruch bei lokalem Class-1-Lock ohne Mainland-Eintrag erzeugt Insel-Merge-Deadlock.
4. `recovery.rs:63-112`: 25-Sekunden-Schreib-Freeze pro Quelle erlaubt `~93 %` Schreib-DoS durch 1 bösen Peer.
5. `clock.rs:33` / `transport.rs:4404`: `45s`-Deadband erlaubt `88s` Drift (> `60s` TTL-Puffer) + Catch-22 bei >60s Heartbeat-Drop.
6. `signing.rs:392-394`: Skalarer `generation`-Vergleich übersieht Rollback, sobald der zurückgesetzte Node den veralteten Checkpoint-Zähler überholt.

---

## 6. Null-Kollisions-Checkliste für Phase 2 (`Core` & `App`) & 5-Schichten-Verifikation

### 6.1 Core- & App-Schnittstellen für den späteren Einbau (nach Meta-Repo `ADR-001` §3/§4)
* **`humoco-proto/src/hmnn.rs`:** Additiv unter `#![forbid(unsafe_code)]`, Pure-Rust, `wasm32`-sauber (`AccessPass`, `HmnnEquivocationProof`, `HotKeyRevocation`, `SwapGovKey`, `FederationDirectory`, `RosterHeartbeat`, `key_suite: u8`, eigener HMNN-PoW-Deckel `> 16` Bit & `HmnnAnchorParams`).
* **`human-money-core`:**
  - Genau ein internes `enum L2Anchor { SyncLock(AnchorManifest), Hmnn(HmnnAnchorParams) }` hinter 2 Funktionen in `l2_gateway.rs` (inkl. aktiver `0..=k`-Re-Attestierung, striktem Verbot eines Rang-1-/Rang-2-Fallbacks und Anhebung von `MAX_CLIENT_POW_ITERS >= 4 * 2^max_bits`).
  - `TransactionBundle` (`schema_version = 2` Anti-Schmuggel-Regel, inkl. optionaler `Tip-Only CommitQc`-/`Roster`-Header-Kette für `0-RTT`-Offline-Kassen), `PayloadType::Generic("hmnn-signing-request+v1")`, `CURRENT_BACKUP_FORMAT_VERSION = 2` (inkl. `backup_ops.rs` Sibling-Merge, `maintenance.rs` Manifest-GC, `reconciliation.rs` Post-Restore-Probing, `l2_intent.rs`).
  - Single-Backend-L2-Coin-Selection + 3-Zeilen-Empfangs-Guard gegen gemischte `[Sync-Lock + HMNN]`-Bündel (`1 L2-Backend + Offline N=0` bleibt gültig). **`l2_finalized_hops` (`FinalizedHopEntry`) und Core-Grundregeln 1–5 bleiben unverändert.**
* **`human-money-app`:**
  - Alle 5 App-L2-Pfade (`checkout/dispatch.rs`, `checkout/execute.rs`, `checkout/precommit.rs` `OwnedGreenCheckout`, `intent_reconciliation.rs`, `l2_anchor_service/static_reconcile.rs` + `vouchers.rs`/`preflight.rs`) sauber verdrahten; dauerhafte Bündel-Validierungsfehler in `verify_bundle_l2_precommit` (inkl. gemischtem L2-Reject) auf `PostDispatchOutcome::Handled` abbilden (kein PoST-ETag-Hänger); identische Ampel (`Green`/`Yellow`/`Red`), 1 schlichte Backend-Einstellung (`CSPRNG`-Spurwahl beim Erstellen, 1 einheitlicher Zellen-Node-Einstiegs-Relay-Client über `POST /v1/lock/quorum` mit ~400-ms-Ausweich-Node, eigenem Zufalls-Node je Gutschein & `2–3`-Node-Hintergrundabgleich, lokale `path_split_count`-Coin-Selection).
* **`humoco-web-of-trust`:**
  - `ServerOffenderList` (`ADR-10`) um die Validierung und Aufnahme von `HmnnEquivocationProof` erweitern (0 Cross-Repo-Abhängigkeiten bleiben gewahrt).
* **`humoco-sync`:**
  - **0 Änderungen** (kein Relay-/Proxy-Code, kein SSRF-Risiko, keine Kopplung an HMNN-Zellenlisten).

### 6.2 Verbindlicher 5-Schichten-Verifikations-Stack bei Reaktivierung
1. **Geschlossene Kombinatorik & Hardware-Physik** (`math.comb` + Bytes/CPU/IOPS/TB-pro-Jahr).
2. **Kalibriertes TLA+ / Exhaustive Model Checking** (inkl. Pflicht-`calib_*`-Gegenbeispielen).
3. **Diskrete Ereignis-Simulation** (Netz-Partitionen, Stall-Fences, Cold-Restart-Churn, `target_seq`-Catch-up).
4. **Spieltheorie & Sybil-Ökonomie** (Beitrittskosten, Abkühlzeit, Pfad-Split-Schutz, `AccessPass`, SST V5, `HmnnEquivocationProof`).
5. **Deterministic Simulation Testing (DST)** + `cargo mutants` / Fuzzing ab Tag 1 der HMNN-v2-Implementierung.

---

## 7. Offene Punkte vor Phase-2-Start & bewusste KISS-Abgrenzungen

1. **Einheitliches Binär-/Signatur-Format für `2/3`-Empfehlungen, `FederationDirectory` & Widerrufe:** Gemeinsames Wire-Layout (`target_min_epoch_id`, `target_min_n`, `max_depth`, `key_suite: u8`) für Phase 1.5 (`1/1` Sync-Server/Hub-Verbünde) und Phase 2 (Zellen/Verbünde) festlegen.
2. **Feinkalibrierung Anti-Spam & Inklusiv-Budget:** Konkrete Werte für Pfad-Split-Limit (`6` vs. `8` Splits), ungebremste Tiefen-Grenze (`32` vs. `64` Hops), Anker-Notbremse (`16.384`), Inklusiv-Budget (`32–64` Hops), `AccessPass`-Ablauf (`30–90d`) und PoW-Staffelung (`<= 18–20` Bit Kasse vs. `22–24` Bit `depth == 0`).
3. **Entscheidung zur Start-Komplexität von Phase 2:** Voller `SnapshotEpoch`-Daten-Umzug (`5–6` Jahre Laufzeit) direkt ab Tag 1 vs. optionaler 2-Jahres-Ultraleicht-Start ohne Daten-Migration (`Roster_{E_create}` pro Gutschein gepinnt).
4. **Erweiterung des formalen Zustandsraum-Prüfers (`TLA+`):** Run 0–4 aus §2.4 erweitern um `N = 1..3`-Wachstum (`max(1, ...)`), getrennte Entfern-/Hinzufüge-Deckel + Einspruchs-Abkühlzeit, `HotKeyRevocation`/`SwapGovKey`, `RosterHeartbeat` mit `roster_valid_until`-Deckel, externen VM-Rollback-Stempel, `target_seq`-Catch-up sowie **`Tip-Only 0-RTT CommitQc`**.
5. **Bewusst NICHT als Start-Pflicht (spätere optionale Kür nach KISS):**
   * *Quorum-signierte 64-MB-Stücklisten (`SnapshotManifest`) für Erstkopien:* Erst ab `> 100 GB` Zellgröße sinnvoll; für junge Zellen reicht ein fortsetzbarer HTTPS-Stream.
   * *Eigenes Shamir-Secret-Sharing im Node-CLI:* Bewusst weggelassen; klare Betriebs-Empfehlung für Vorstands-Tresor / Standard-Tools reicht.
   * *Kryptografische Blind-Signaturen (Schnorr/Ristretto) für `AccessPass` & zustandslose `C2SP tlog-witness`-Zeugen:* Spätere optionale Härtung; stichprobenartige Bündel-Pässe (`quota = 1`) mit grobem Ablauf-Monat + auf allen Servern gespiegeltes `FederationDirectory` reichen für den Start.
