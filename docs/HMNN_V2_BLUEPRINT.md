# HMNN v2+ — Architektur-Blueprint & Verifikations-Dossier (Zellen- & Verbund-Modell)

> **Status:** Aktive Phase-2-Umsetzung (`2.0.0-alpha.1`, `NODE-005` / `PROTO-012`) & Ziel-Blueprint — **Zellen- & Verbund-Modell inkl. Start-Guthaben & Zell-Marken** (Stand **2026-12-15**; kanonische Spezifikation im `human-money-node`-Repository, technische Byte-/API-Spezifikation siehe [`docs/SPEC.md`](SPEC.md), Anti-Spam- & Anreiz-Architektur siehe [`docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md`](../../docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md); Launch `v1.0` startet mit Offline L1 + `humoco-sync` `N = 1`, während HMNN v2+ als gleichberechtigtes Notar-Netz dauerhaft daneben existiert).  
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
3. **Phase 2 (HMNN v2+ Zellen- & Verbund-Netzwerk):** Sobald echte Nachfrage nach weltweitem Handel unter völlig Fremden, höheren Beträgen mit Mehrserver-Ausfallsicherheit und mindestens `10–25` unabhängige, erprobte Betreiber vorhanden sind. Im Simple Mode der App unterscheidet die Oberfläche glasklar zwischen dem einzelnen `humoco-sync`-Server (**„Online-Postfach“**, kurz *„Postfach“*) und einer Mehr-Server-Zelle (**„Notar-Netz“**, z. B. internationale Standard-Zelle *„Global-1“*, die Betreiber nahtlos über Epochen hinweg ersetzt). Damit entsteht das gewünschte **„ein weltweiter Notar“-Erlebnis**, während im Hintergrund das offene **Zellen- & Verbund-Modell** Monopolbildung, Zensur und Kapazitätsgrenzen abfängt.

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
* **Pflicht-Felder in `Roster_E` (`roster_valid_until`, `cell_mode`, `key_suite`, `protocol_version`, `root_stamp_pub`, `min_cert_seq`, `max_retention_quarters`, `2` Schlüssel je Betreiber):**
  * **`roster_valid_until` (`<= issued_at + 180d`):** Kalt von `>= Q` `gov_sk`s signiertes Ablaufdatum der Betreiber-Liste. Heiße `RosterHeartbeat`s dürfen `signed_roster_ts` **niemals** über `roster_valid_until` hinaus verlängern.
  * **`cell_mode` (`Active` | `Draining { drain_until_quarter }`):** Im Modus `Draining` lehnen ehrliche Server neue `depth == 0`-Einträge hart ab (`HTTP 410 cell_draining`), bedienen laufende Gutscheine bis `drain_until_quarter_end + 31d` regulär auf **Grün** und gehen danach geordnet in `Retired` über (kein endloses Hinauszögern der Abschaltung durch alte Clients).
  * **`key_suite: u8` (`1 = Ed25519`):** 1-Byte-Post-Quanten-Reserve auf `RosterCheckpoint`, `2/3`-Empfehlungs-Zertifikaten und `FederationDirectory` (ermöglicht in den 2030ern ein In-Place-Upgrade z. B. auf `2 = Hybrid Ed25519 + ML-DSA-44`, ohne die `network_id` zu verlieren; Layer-1-`SHA-256` und `XChaCha20-Poly1305` sind bereits PQ-sicher, neue Gutscheine wechseln bei Bedarf auf `HUMOCO_HMNN_ANCHOR_V2\0`).
  * **`root_stamp_pub`, `min_cert_seq` & `2` Betreiber-Schlüssel (`gov_pub`, `lock_pub`):** Ein statischer kalter Zell-Stammschlüssel (`root_stamp_pub`) signiert kurzlebige **`DelegationCert`s (`141 B`, `1–3` Monate)** für die einzelnen Ausgabe-Server der Zelle (`server_base_pub` + Anteil `server_share_bps <= 25 %`); über das Hochsetzen von `min_cert_seq` widerruft die Zelle kompromittierte Einzel-Server sofort (`0 Tage`), ohne das zentrale Bündnis-Verzeichnis (`FederationDirectory`) ständig neu signieren zu müssen.
* **Korrigierte Änderungs-, Abkühl-, Schlüssel- & Notfall-Regeln:**
  1. **Wachstums-Fix für kleine Zellen:** Pro Epoche darf mindestens `1` Wechsel stattfinden (`max(1, min(4, floor((K - 1) / 3)))`), damit Zellen der Größe `1..3` organisch wachsen können.
  2. **Getrennter Entfern-/Hinzufüge-Deckel & transparente Ankündigungsfrist:** Das Entfernen nachweislich toter Server darf etwas großzügiger gedeckelt sein als das Hinzufügen neuer Server (weiterhin gedeckelt auf `<= floor((K - 1) / 3)` je Epoche). **Schutz gegen Nacht-und-Nebel-Aktionen in vertrauenswürdigen Zellen:** Reguläre Rauswürfe erfordern eine vorherige öffentliche **Ankündigungsfrist** (`7 Tage`) rein zur Transparenz (Push-Alarm an alle Betreiber, sodass bei Missverständnissen oder kurzen Ausfällen die `2/3`-Mehrheit einfach ihre Signatur zurückzieht — **bewusst kein Einzel-Veto im Protokoll** gegen `>= 2/3` kalte `gov_sk`-Signaturen). Freiwillige Austritte oder `EquivocationProof`-gestützte Entfernungen gelten ohne Wartezeit **sofort (`0 Tage`)**; laufende `CREATE`-/`POSTAGE`-Zell-Marken der Nutzer laufen über die `7d`-Kulanz bzw. die übrigen Ausgabe-Server der Zelle nahtlos weiter.
  3. **Saubere Schlüssel-Trennung (`gov_sk` / `lock_sk` / `root_stamp_sk` + `DelegationCert`), `HotKeyRevocation` & `SwapGovKey`:**
     * **Kalter `gov_sk`** (Offline-Abstimmung für `Roster_{E+1}`), **heißer `lock_sk`** (Sperr-Quittungen & `RosterHeartbeat`) und **Zell-Stammschlüssel `root_stamp_sk` samt kurzlebigen `DelegationCert`-Ausgabe-Schlüsseln (`server_base_pub`)** sind strikt getrennt. Ein gehackter Sperr-VPS kapert niemals die Betreiber-Liste und macht bereits ausgegebene **Zell-Marken** nicht ungültig; ein geleakter Ausgabe-Server (`<= 25 %` Tageslimit) gefährdet niemals den Sperr-Kern.
     * **`HotKeyRevocation` (Sofort-Not-Aus für `lock_pub`):** 1-Signatur-Nachricht des betroffenen Betreibers mit seinem kalten `gov_sk` (`Sign(my_gov_sk, "HUMOCO_HOT_KEY_REVOKE_V1" || network_id || epoch_id || my_lock_pub)`) mit **0 Abkühlzeit** und ohne Peer-Abstimmung → alle Server sperren diesen `lock_pub` sofort für neue Quittungen und Heartbeats (laufende Zell-Marken bleiben unberührt); der Ersatz-`lock_pub_new` aktiviert erst nach dem nächsten `EpochFrozenSnapshot(E)` ohne Mitglieder-Churn.
     * **Ausgabe-Server-Not-Aus (`min_cert_seq`):** Kompromittierte Ausgabe-Server werden durch Hochzählen von `min_cert_seq` im Verzeichnis/Roster ohne Verzicht auf bestehende `CommitQc`s sofort (`0 Tage`) entzogen; andere Ausgabe-Server der Zelle (`75 %` Restkapazität) stempeln nahtlos weiter.
     * **`SwapGovKey`:** In-Place-Tausch eines `gov_pub` in `Roster_{E+1}` (freiwillig mit `old_gov_sk` ohne Wartezeit/Churn; bei Schlüsselverlust über `>= Q` andere `gov_sk`s + öffentliche Ankündigungsfrist ohne Protokoll-Veto).
  4. **Automatisches `RosterHeartbeat` (mit heißen Schlüsseln, volle Stunden & kein Altdienst nach Wechsel):** Unveränderte, gesunde Zellen verlängern `signed_roster_ts` für `H4` automatisch **stündlich (`1h` + sofort bei Neustart)** auf deterministischen vollen Stunden (`floor(now / 3600) * 3600`), sodass mindestens `Q` aktive Server ohne Koordination exakt dieselben Bytes mit ihrem **heißen `lock_sk`** signieren. **Harte Protokoll-Regel:** Sobald `Roster_{E+1}` aktiv ist, unterschreibt kein ehrlicher Server mehr ein `RosterHeartbeat` für `Roster_E` (alte Listen „trocknen“ sofort aus). Ehrliche Server lehnen Heartbeats mit `ts > local_utc + 900s` (`15 Min.` Live-Uhren-Toleranz) oder `ts > roster_valid_until` ab und speichern sie nicht. So löst Abstimmungs-Müdigkeit innerhalb der 180-Tage-Frist nie `roster_stalled` aus, während echte Ausfälle `> 1/3` innerhalb von `48h` zuverlässig erkannt werden und ein objektiver Uptime-Messwert entsteht.
  5. **Domain-/Hoster-Umzug ohne Listen-Wechsel:** `HUMOCO-LOCK-DELEGATE-V1` für HMNN-Zellen wird vom **`gov_sk`** signiert und **von allen `N` Zellen-Nachbarn in `GET /v1/roster/chain?from=<epoch>` mitausgeliefert** – funktioniert auch bei plötzlichem Verlust der alten Domain und verbraucht keinen Änderungs-Platz.
* **Konkreter Gründungs- & Betriebs-Workflow:**
  1. Server #1 erzeugt kalten `gov_sk`, heißen `lock_sk` sowie den Zell-Stammschlüssel `root_stamp_sk` (bzw. M-of-N-Multisig für `root_stamp_pub`) und die Gründungs-Urkunde → feste `Cell-ID` (`network_id`) + `Roster_0`.
  2. Ein neuer Partner erstellt eigene Schlüssel und übermittelt eine kompakte „Betreiber-Visitenkarte“ (öffentliche Schlüssel + HTTPS-Endpunkt).
  3. Bestehende Betreiber (`>= 2/3`) signieren `Roster_{E+1}` offline per CLI-Werkzeug; ein rein informeller Sammel-Endpunkt auf den Servern zeigt transparent den Stand (`X von Y` Unterschriften + Rest-Abkühlzeit).
  4. Der neue Server zieht den Stand per HTTPS-Catch-up nach (`EpochFrozenSnapshot(E)`) und wird exakt zum Epochen-Stichtag stimmberechtigt.
  * **Betriebs-Disziplin & 3-Wellen-Updates:** Start idealerweise direkt mit **4 bis 7 befreundeten Initiativen/Vereinen** (die bereits `humoco-sync`-Einzelserver im Praxisbetrieb erprobt haben), gestreut über verschiedene Hoster und Länder. **Feste Wochentags-Wartungsfenster (`slot_index % 5`)**, striktes **Verbot von Auto-Updatern** und **3-Wellen-Ausrollung**: Welle 1 (`1–2` Canary-Server `48–72h`) → Welle 2 (`<= floor((N-1)/3)`) → Welle 3 (Rest). Minor-Versionen halten `redb` **rückwärtslesbar** (sofortiger Binary-Downgrade ohne Disk-Backup möglich); Protokoll-Änderungen erst über `protocol_version` in `Roster_{E+1}` zum Epochen-Wechsel.

### 3.2 Baustein B — Daten-Ebene, HTTPS-Catch-up, Handy-Turbo, Lebenszyklus & Read-Only-Status

* **100 % HTTP/2 über Port 443 (genau 10 blinde Notar-Server-Routen + 1 blinder Zell-Marken-Ausgabe-Endpunkt), binärer Hot Path & 0 P2P-Gossip (0 Änderungen in `humoco-sync`):**  
  Komplettes Server-zu-Server-P2P-Netz, eigener Server-zu-Server-Port, QUIC-Transport aus `v1-archive`, Dunbar-Gossip und 728-LoC-`NetworkClock` entfallen ersatzlos (**über 18.600 LoC gespart**, keine Hoster-/Firewall-/Zertifikats-Hürden). Alle Kommunikation läuft einheitlich auf **Port 443 über HTTP/2** (optional HTTP/3) mit dauerhaft offenen Keep-Alive-Verbindungen zwischen den `N - 1` festen Servern. Jede Antwort liefert die aktuelle `epoch_id` (`4 Bytes` / `X-Hmnn-Epoch`). Ebenso entfällt jeder Weiterleiter in `humoco-sync` (null PHP-Webspace-Hürden, null SSRF-/Open-Proxy-Risiko).
  * **Genau 10 blinde Notar-Server-Routen (`docs/SPEC.md` §6) + 1 Heimat-Zell-Marken-Ausgabe-Endpunkt (`POST /v1/stamp/issue`):**
    - *Client↔Notar (4):* `POST /v1/lock/quorum` (binär), `GET /v1/lock/{anchor_id}` (binär), `GET /v1/roster/chain?from=<epoch>` (RAM-gecachetes JSON; ersetzt getrennte `/latest`- und `/{epoch}`-Routen und liefert fehlende `Roster`-Schritte + aktuelles `2/3`-`RosterHeartbeat` + Widerrufe + Domain-Umzüge in 1 Aufruf), `GET /v1/directory` (RAM-gecachetes JSON mit `70 B` je Bündnis-Zelle).
    - *Server↔Server (4, proxy-tauglicher `X-Hmnn-*`-`lock_sk`-Header mit `±60s`-Timestamp & 16B-Nonce nur am HTTP-Umschlag, niemals im Sperr-Eintrag):* `POST /v1/lock` (binär, `1..=32` Einträge strikt in aufsteigender `depth`-Reihenfolge je `anchor_id`, **leitet `(Bündel, StampAttachment)` 1:1 unverändert weiter** + asynchrones Nachschieben fertiger `CommitQc`s an alle `N - 1` Partner), `GET /v1/sync/delta?since_seq=<u64>` (binär), `GET /v1/snapshot/{epoch}?cursor=<u64>[&bucket=<00..ff>]` (binär, `48 KiB`-Seiten-Stream), `POST /v1/peer/pulse` (JSON, gemeinsamer ~15-Min.-Takt- & Ereignis-Endpunkt für stündliche `RosterHeartbeat`-Teilsignatur, VM-Rollback-Stempel, `EpochFrozenSnapshot`-Teilsignatur sowie Sofort-Push von `HotKeyRevocation` / `HmnnEquivocationProof`).
    - *Betrieb/Governance (2):* `GET /v1/status` (RAM-gecachetes JSON), `GET/POST /v1/governance/proposals` (JSON-Sammel-Endpunkt).
    - *Heimat-Zell-Marken-Ausgabe (strikt getrennt vom blinden Sperr-Kern — 0 Benutzerkonten auf Sperr-Knoten):* `POST /v1/stamp/issue` auf einem erreichbaren Typ-A/B/C-Ausgabe-Server der eigenen Heimat-Zelle (hält `server_base_sk` + `141B DelegationCert`) zum ~`50 ms`-Ein-Schritt-Stempeln blinder `CREATE`- und seltener `POSTAGE`-Marken (`0 Bytes` Nullifier-DB!).
  * **Performance-Hebel im Server-Kern:** **Group-Commit (`fdatasync`-Batching)** im Persistenz-Worker, **Ed25519-Batch-Verifikation** sowie `< 100 µs` Ristretto255-Schnorr- (oder `40 µs` RSA-2048-)Prüfung vor jedem DB-Write, schneller **RAM-Vorab-Index (`locks[slot]`)**, **`1..=32`-Bündelung** sowie der proxy-taugliche **`X-Hmnn-*`-Signatur-Header mit `lock_sk`** (voll kompatibel hinter Nginx/Caddy).
  * **Kasse / Sperren — Gebündeltes 1-Node-Einstiegs-Relay & zwingende Relay-Prüfpflicht (`POST /v1/lock/quorum`, `1..=32` Einträge):** Das Handy sendet **`1..=32` `701B LockEntry`s** (innerhalb desselben Gutscheins aufsteigend nach `depth`; bei `depth == 0` mit `+1 Byte` `initial_allowance` ∈ `{127, 255}`) plus **höchstens ein gemeinsames `StampAttachment` (`~242–274 B`)** in **1 einzigen binären HTTP/2-Aufruf**:
    - *Normalfall im Alltag (`depth >= 1` & Start-Guthaben `branch_allowance > 0`, ~95–99 %):* **0 Zell-Marke, 0 Heimat-Kontakt** — das Handy sendet das Bündel direkt an **1 schnellen zufälligen Relay-Server der Ziel-Zelle**.
    - *Erstellung (`depth == 0`) & seltene Nachporto-Fälle (`branch_allowance == 0`, ~1–5 %):* Die App berechnet `bundle_root` + nötige Gewichtsklasse vorab lokal, holt in `~50 ms` 1 blinde Zell-Marke (`CREATE` zwingend nur von der eigenen Heimat-Zelle; `POSTAGE` von einer beliebigen aktiven Heimat-Ausgabe-Stelle Typ A/B/C) per `POST /v1/stamp/issue` (bei Ausfall eines Ausgabe-Servers nahtlos über einen der `6–24` anderen Ausgabe-Server der Heimat-Zelle) und sendet `(Bündel, StampAttachment)` an **1 Relay-Server der Ziel-Zelle** (bei Timeout/Teil-Quorum unveränderter Failover-Retry an 2./3. Relay-Server nach `~400 ms`).
    - *Zwingende Geschwister-Prüfpflicht hinter dem Relay (`POST /v1/lock`):* Der Relay-Server leitet `(Bündel, StampAttachment)` **1:1 unverändert** über dauerhafte HTTP/2-Keep-Alive-Links an alle `N - 1` Geschwister-Server weiter. **Kein Geschwister-Server vertraut dem Relay blind!** Jeder einzelne Ziel-Server prüft in strenger Reihenfolge: **(1) Idempotenz-Kurzschluss (`~5 µs`)** auf `locks[slot]` (bekannter `entry_hash` liefert sofort gespeicherte Quittung/`CommitQc` bei `0` Leckbecken-Last und `0` Signatur-CPU) → **(2) Fail-Fast Marken- & Zertifikats-Prüfung (`< 100 µs`)** (`purpose`, `epoch_month` mit `+7d`/`+24h` Kulanz, `FederationDirectory`-Status `ACTIVE`, `141B DelegationCert` inkl. `cert_seq >= min_cert_seq`, Key-Tweaking `P_attr`, blinde Signatur über `H`) → **(3) Ketten- & 50/50-Start-Guthaben-Prüfung** (`weight_class >= total_postage`) → **(4) 3 kontinuierliche GCRA-Tages-Leckbecken & atomarer Commit** (nur wenn `newly_inserted_postage > 0` **und** `issuer_cell_id != eigene cell_id`).
  * **Gestaffelte Client-Frische & Hintergrund-Abgleich (Eclipse-Schutz):** Im Alltag prüft die App **`3` zufällige Zellen-Nodes (`2` bei `N = 4`)** über `GET /v1/roster/chain?from=<epoch>` (und `GET /v1/directory`). Im Lange-Offline-Fallback fragt sie erst die übrigen Server aus `Roster_old` (inkl. Domain-Umzügen), dann `FederationDirectory` oder eine kompakte `Roster`-Kette vom Zahlungspartner; sonst fail-closed auf Offline-**Gelb**.
* **Robustes HTTP/2-Catch-up-Protokoll, Shadow-Warm-Up & externer VM-Rollback-Schutz:**
  * **Per-Peer-Cursor-Catch-up (`GET /v1/sync/delta?since_seq=<u64>`) & Shadow-Warm-Up:** Weil im führerlosen FastPay-Betrieb Einträge in verschiedener Reihenfolge eintreffen, führt jeder Server ein monotones Eingangs-Log (Einträge inkl. `branch_allowance`, unfinalisierte `StampAttachment`s sowie fertige `CommitQc`s, plus VM-Rollback-Stempel). `/v1/sync/delta` und `/v1/snapshot/{epoch}` **umgehen Quoten-/Leckbecken-Ablehnungen immer**. Für einen nahtlosen Neustart unter Dauerlast nutzt der Server **Shadow-Warm-Up**: erst per Delta bis `< 1 Sek.` aufholen, dann kurz live über `POST /v1/lock` **nur mitspeichern (noch nicht selbst unterschreiben)** + letztes Delta bis Einschaltmoment einspielen → Lücke exakt `0` ohne Schreib-Stopp. Die flüchtigen GCRA-Leckbecken (`~200 KB` RAM) brauchen weder DB-Persistenz noch Nachhol-Hydrierung.
  * **Externer VM-Rollback-Schutz (`H5`):** Jeder Server bettet seinen eigenen `(epoch_id, write_seq, signing_state_hash)` in `POST /v1/peer/pulse` und Delta-Antworten ein. Bei **jedem Neustart** fragt er `>= Q - 1` Nachbarn nach dem höchsten dort bekannten eigenen Stempel → ein komplettes Hoster-VM-Snapshot-Restore (das `redb` + `SigningState` zusammen zurückdreht) wird sofort erkannt und triggert `Self-Freeze` statt eines versehentlichen `EquivocationProof`-Selbst-Banns. **Goldene Betriebsregel: Lock-Volume niemals aus einem Backup wiederherstellen!**
  * **3-Schritt-`EpochFrozenSnapshot` & 256-Töpfe-Anti-Entropy (`8 KB`):** Entkoppelt von seltenen kalten `RosterSeq`-Wechseln läuft ein heiß signierter `EpochFrozenSnapshot` **monatlich (`30 Tage`) oder gezielt bei Bedarf** in 3 Schritten: (1) ab `T_freeze` landen neue Writes in `slotE1` (`slotE` stillgelegt) → (2) `60s` Delta-Nachzug & `Heal-Before-Sign` → (3) deterministische **zweiteilige** Streaming-Prüfsumme (`locks_digest` über **256 feste Prefix-Töpfe `anchor_id[0]` = `8 KB` Anti-Entropy-Raster** inkl. `branch_allowance` + `accounting_digest` ausschließlich über `CommitQc`-finalisierte `depth == 0`-Einträge; **`passes_digest` & Nullifier-Tabellen entfallen komplett!**) → Signatur per `POST /v1/peer/pulse`.
* **Schlanker Lese-Schutz (kein 28-Tage-Lese-Thermometer):**
  * `GET /v1/sync/delta` & `GET /v1/snapshot/{epoch}` laufen binär (`application/octet-stream`) ausschließlich für über den proxy-tauglichen **`X-Hmnn-*`-`lock_sk`-Signatur-Header** authentifizierte Partner aus `Roster_E` (oder `Roster_{E+1}`-Kandidaten) mit engem Stream-Limit (`2–4` parallele Peers);
  * `GET /v1/lock/{anchor_id}` für Kassen läuft ebenfalls binär (`application/octet-stream`) ohne Signatur über einen strikt isolierten Worker-Pool (max. `25 %` der Server-Kapazität);
  * `GET /v1/roster/chain`, `GET /v1/directory`, `GET /v1/status` & `GET /v1/governance/proposals` werden als leichtes JSON direkt aus gecachtem RAM (`Arc<Bytes>`) ohne Datenbankzugriff bedient.
* **`HmnnEquivocationProof` & `QC_E`-Heilung ohne falsche Banns:**  
  `HmnnEquivocationProof` (eigenständig in `humoco-proto/src/hmnn/`, da Sync-Lock `EquivocationProof` an `LockReceipt` gebunden ist) gilt strikt für zwei widersprüchliche `FirstWrite`-Quittungen desselben `lock_pub` mit identischer `(network_id, epoch_id, slot)`. Heilt ein Server innerhalb von Epoche `E` via `CommitQc_E`, liefert er ab sofort die gespeicherte `CommitQc_E` aus und **darf in derselben Epoche `E` niemals eine zweite `FirstWrite`-Quittung für einen anderen `entry_hash` unterschreiben** (neue eigene Quittung frühestens ab Epoche `E+1`).
* **Einheitliches Format, `0-RTT`-Offline-Kasse & Laufzeit-Optionen:**  
  Übernimmt `701B LockEntry`, `CausalOutputProof` (B1), AEAD, reines Ed25519 (`< 2 ms` Batch-Prüfung), Group-Commit (`fdatasync`-Batching) vor jeder Quittung sowie `EpochFrozenSnapshot(E)` + `slotE`/`slotE1` + `QC_E`-Heilung für **bis zu 10 Jahre Gutschein-Laufzeit + 1 Jahr Rundungs-/Puffer-Reserve (`MAX_HMNN_RETENTION_QUARTERS <= current_quarter + 44`, 11 Jahre) + 30 Tage Löschfrist (`+ 1d` Uhrzeit-Puffer)** (analog zu `v1-archive` `MAX_LOCK_TTL_YEARS = 11` und den L1-Gutschein-Standards; jede Zelle kann in `Roster_E` optional ein kürzeres zell-eigenes `max_retention_quarters` setzen).  
  * **`0-RTT`-Offline-Kassen-Grün:** Für HMNN v2+ reicht **1 Spitzen-Quittung (`Tip-Only CommitQc`, ~`0,5–0,9 KB`)** (plus bei Bedarf die kleine `Roster`-Header-Kette ~`3 KB`/Epoche). Automatisches Offline-`0-RTT`-Grün gilt strikt nur bei gültigem `roster_valid_until` und frischem lokalem Widerrufs-/`ServerOffenderList`-Stand (**`<= 24 Stunden`**), sonst ehrlich `Yellow`.
  * **Fest entschiedener Start-Umfang (Variante A ab Tag 1):** Phase 2 startet direkt im Voll-Ausbau mit `EpochFrozenSnapshot(E)`, getrennten `slotE`/`slotE1`-Tabellen und `QC_E`-Heilung für bis zu `10+1` Jahre Laufzeit (der früher diskutierte 2-Jahres-Ultraleicht-Start ohne Epochen-Snapshot entfällt).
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
  * *Zell-Marken-Statistik & Leckbecken-Füllstand:* Laufende GCRA-Tages-Leckbecken (`Partner-Zelle`, `Server-Sub-Limit`, `Globaler Fremd-Deckel`), deterministische Zählung der im `EpochFrozenSnapshot` finalisierten Einträge (`branch_allowance`-Start-Budgets), **`foreign_relay_share_pct`** und gemessene Heartbeat-Uptime gegen Trittbrettfahrer sowie optional **`live_ingress_ratio`** (nur für kommerzielle Modell-B-Zellen).
  * **Schlanker Push-Alarm (~50 LoC Webhook für Matrix / Signal / E-Mail):** Alarmiert aktiv bei 5 roten Ereignissen: (a) **jeder neue `Roster_{E+1}`-Vorschlag** (macht die öffentliche Ankündigungsfrist im Alltag wirksam), (b) Ausfall-Puffer `<= 1` über `Q`, (c) `Self-Freeze` / `roster_stalled`, (d) Disk `> 80 %`, (e) verpasstes Heartbeat / TLS-Ablauf `< 14d`.

### 3.3 Baustein C — Eingebautes Start-Guthaben, blinde Zell-Marken, 3 GCRA-Leckbecken & `0` Proof-of-Work

*(Vollständige Begründung und alle 7 Red-Team-Angriffsrechnungen siehe [`docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md`](../../docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md).)*

* **Baustein 1 — Eingebautes Start-Guthaben (`branch_allowance`, `+1 Byte u8`, sturer `50/50`-Split):**
  * **Idee:** Jeder bei der Heimat-Zelle erstellte Gutschein (`depth == 0`) kauft einmalig sein eigenes eingebettetes **Start-Guthaben** (`initial_allowance: u8 ∈ {127, 255}`, Default **`127`** für bis zu `128` abgedeckte Einträge/Zustände; optional `255` für `256`). Im Alltag (`depth >= 1`) reist kein Pass, keine Marke und keine Heimat-Zelle mehr mit — jeder Ziel-Server speichert schlicht `+1 Byte` `branch_allowance` (`0..=255`) je Eintrag in seiner Sperr-DB (`0 B` Änderung an Layer 1 / `ProofChain` und `0 B` am `701B LockEntry`).
  * **Laufzeitfaktor `T(q)` (monoton am Quartalswechsel):** Rest-Quartale `Δq = max(0, retain_until_quarter - current_quarter)` → `0..=12` (`<= 3 J.`): `1` · `13..=24` (`<= 6 J.`): `2` · `25..=36` (`<= 9 J.`): `3` · `37..=44` (`> 9 J.`): `4` (da `T_raw` monoton mit `Δq` wächst, zahlt ein leicht nachhinkender Client im Vorquartal `now_q - 1` automatisch `>= T(now_q)` — ohne Sonderzweig). Bei `depth == 0` gilt zwingend `W_create = (initial_allowance + 1) * T(q)` (`CREATE`-Klassen `128 / 256 / 512 / 1024`) — **erlaubt ausschließlich über eine `CREATE`-Zell-Marke der eigenen Heimat-Zelle**.
  * **Deterministische `50/50`-Vererbung & 1-€-Saboteur-Schutz (`depth >= 1`):**
    - *Glatte Weitergabe (`has_change == 0`):* Wenn `M = parent.branch_allowance > 0` → `required_postage = 0`, Kind erhält **`M - 1`**. Erst bei `M == 0` → `required_postage = T(expiry_q)`, Kind erhält `0`.
    - *Teilung / Split (`has_change == 1`, Modell A):* Wenn `M > 0` → `required_postage = 0`, Ausgang `0` erhält **`floor(M / 2)`** (`= ceil((M - 1) / 2)`), Ausgang `1` erhält **`floor((M - 1) / 2)`** (z. B. `127 → 63 / 63 → 31 / 31 → ... → 1 / 1`, Summe `1 + 63 + 64 = 128`). Bei `M == 0` → `required_postage = T(expiry_q)`, beide Ausgänge erhalten `0`.
    - **Mathematischer Erhaltungssatz:** $\sum(\text{abgedeckte Einträge}) + \sum(\text{Blatt-} \text{branch\_allowance}) = M_{\text{root}} + 1$. Selbst bei `500` gekaperten Gutscheinen mit Wegwerf-Schlüsseln ist die Gratis-Plattenlast hart auf `500 × 128 KB = 64 MB/Server` gedeckelt; und ein 1-€-Saboteur, der seinen Teilzweig zersplittert, verbrennt **nur seine eigenen `63` Start-Guthaben-Einträge**, während alle `63` übrigen Mitinhaber `100 %` ihres Start-Guthabens behalten (**kein Victim-Billing** auf Alice!).
* **Baustein 2 — Blinde Zell-Marken (`cell_stamp`) im Ein-Schritt-Verfahren & `141B DelegationCert`:**
  * Für `depth == 0` (Erstellung auf Heimat-Zelle) und seltene **`1–5 %`-Nachporto-Fälle (`M == 0`)** erzeugt die App deterministisch `bundle_root = SHA-256("HUMOCO_BUNDLE_ROOT_V1" || count: u8 || entry_hash_1 || ... || entry_hash_k)` sowie die blinde Stempel-Nachricht `H = SHA-256("HUMOCO_STAMP_MSG_V1" || target_cell_id || bundle_root || purpose || epoch_month || weight_class)` (`POSTAGE`-Klassen **`4 · 16 · 64 · 128`**; `CREATE`-Klassen **`128 · 256 · 512 · 1024`**).
  * **1-Schritt-Stempelung (`POST /v1/stamp/issue`, `~50 ms`, 100 % blind):** Der Heimat-Ausgabe-Server sieht `purpose`, `epoch_month` und `weight_class` im Klartext (über Key-Tweaking `t = HashToScalar("HUMOCO_STAMP_TWEAK_V1" || P || purpose || epoch_month || weight_class)`, `P_attr = P + t·G`), erfährt aber weder `anchor_id`, Betrag noch `target_cell_id`. Kryptografisch zwingend ROS-sicher: **ROS-sicheres Blind-Schnorr** (*Clause-Blind-Schnorr / Kastner–Loss–Xu 2022* über Ristretto255, `~96–128 B`, `~0,1 ms` Prüfung) oder **RFC 9474 `RSABSSA`** (`256 B`, `~40 µs`, 100 % zustandslos).
  * **`141B DelegationCert` & `~242–274 B` `StampAttachment`:** Reist nur bei `depth == 0` oder `M == 0` im Bündel mit (`0 Bytes` Nullifier-Datenbank auf der Ziel-Zelle, da `cell_stamp` fest an `target_cell_id + bundle_root` klebt!). Gültigkeit `epoch_month`: aktueller UTC-Monat + **`+7 Tage`** Vormonat-Kulanz + **`+24 h`** Folgemonat-Toleranz (Pre-Roll neuer Zertifikate ab Tag 25). Verfällt bei `HTTP 429` oder Relay-Failover **niemals**.
* **3 kontinuierliche Tages-Leckbecken (GCRA) & `0` Proof-of-Work:**
  * Nur wenn ein Bündel *neu eingefügtes* Nachporto trägt (`newly_inserted_postage > 0`) **und** von einer fremden Bündnis-Zelle (`issuer_cell_id != local_cell_id`) stammt, prüft jeder Ziel-Server `3` flüchtige GCRA-Leckbecken (`~200 KB` RAM gesamt bei 500 Bündnis-Zellen):
    1. **Partner-Zell-Becken:** `Q_cell_day = 5.000` Einheiten/Tag (Burst `10.000`; optional lokale B2B-Konfig `cell_id -> custom_Q_day`);
    2. **Einzel-Server-Sub-Becken:** `server_share_bps <= 2500` (`25 %` = max. `1.250`/Tag, Burst `2.500`, LRU `10.000` Einträge) — 1 gehackter Ausgabe-Server legt niemals die anderen `75 %` seiner Zelle lahm;
    3. **Globaler Fremd-Deckel:** `Q_global_day = 50.000` Einheiten/Tag (Burst `100.000`, `<= 12,5–50 MB/Tag/Server` selbst bei koordiniertem `N`-auf-`1`-Angriff).
  * **`0` Proof-of-Work & keine IP-Sperren:** PoW entfällt ersatzlos (`pow_nonce = 0`, 0× ASIC/GPU-Vorteil, schont Handy-Akkus). Anonymes/kostenfreies Erstellen (`Free`) liegt sauber auf Layer 1 Offline sowie in Phase 1 (`humoco-sync`); jede HMNN-Erstellung (`depth == 0`) benötigt genau 1 blinde `CREATE`-Marke der eigenen Heimat-Zelle. Statt IP-Banns verwirft jeder Server Müll vor jeder DB-/Signatur-Arbeit in Nanosekunden bzw. schützt sich durch `< 100 µs`-Signaturprüfung und Idempotenz (`~5 µs`).
* **Max. `1` Start-Eintrag (`depth == 0`) pro `anchor_id` & einheitliches `6`-Split-Limit:**
  * Server erzwingen höchstens `1` `depth == 0`-Eintrag je `anchor_id`, `HmnnAnchorParams.network_id == local_network_id` sowie das einheitliche L1/L2-Limit **`MAX_SPLITS_PER_PATH = 6` Splits pro Zweig** (`2^6 = 64` Stücke, `MAX_PATH_DEPTH = 256`, `MAX_ENTRIES_PER_ANCHOR = 16.384`).
  * *Unsichtbare App-UX:* Im Alltag (`95–99 %`, `branch_allowance > 0`) bleibt die Bäckerei-Kasse 100 % marken- und heimatzell-frei. Nur bei `branch_allowance == 0` (`1–5 %`) klebt das Handy unsichtbar 1 `POSTAGE`-Marke der eigenen Heimat-Zelle auf das Bündel. Dank „Mittig-Teilen“ (`coin_selection.rs`), freundlichem Aufrundungs-Hinweis ab Split `4–5` und Stückelungs-Hilfe beim Erstellen reicht `M_root = 127` weit über typische Gutschein-Ketten hinaus.

### 3.4 Baustein D — Organisches Vertrauen, `FederationDirectory` (`<= 64 KiB`, `70 B`/Zelle) & geschärfte Verbund-Leitplanken

* **Goldene Regel:** Gutscheine verankern **immer nur ihre eigene Sperr-Zelle**, niemals einen Dach-Verbund.
* **Dezentraler Erststart (`FederationDirectory`, max. `64 KiB`, `GET /v1/directory`):**  
  Ein kompaktes `2/3`-signiertes Verzeichnis (mit `key_suite: u8`), ausgeliefert von **jedem** Zellen-Node (im Hintergrund von `2–3` zufälligen Nodes abgeglichen) sowie per QR übertragbar, enthält für jede anerkannte Bündnis-Zelle einen **70-Byte-Eintrag**: `(cell_id [32B], root_stamp_pub [32B], status [1B: 1=ACTIVE, 2=THROTTLED, 0=REVOKED], tier_flags [1B: Typ A/B/C], min_cert_seq [u32 LE])` — bei **500 Bündnis-Zellen weltweit nur `35 KB`** (zuzüglich offenen Spuren, `Roster_E`-Köpfen, Widerrufen und `ServerOffenderList`, ganz ohne zentralen `humoco.org`-SPOF und ohne Änderungen an `humoco-sync`).
* **3 Vertrauens-Wellen (0 Server-zu-Server-Kopplung zwischen Zellen):** (1) gespiegeltes `FederationDirectory` / QR-Code → (2) bestehendes `humoco-wot` (`ADR-08` Vereins-Siegel) → (3) universelles `2/3`-Empfehlungs-Zertifikat.
* **Geschärftes `2/3`-Empfehlungs-Zertifikat für Zellen & Verbünde:**
  * Verbünde (technisch `2/3`-Zellen ohne eigene Sperr-Speicherung) signieren Empfehlungen, Widerrufe und eigene Roster (`roster_valid_until`, `key_suite: u8`) strikt mit **kalten `gov_sk`s**.
  * Inhalt: Aussteller-`Cell-ID` + `2/3`-Signatur über unveränderliche Ziel-`Cell-ID`, **`target_min_epoch_id: u32`**, **`target_min_n`**, Rolle (`Sperr-Zelle` | `Sync-Server` | `Verbund`), **strikt abnehmende `max_depth`** (`child.max_depth <= parent.max_depth - 1`; nur `role == Verbund` darf weiterempfehlen, Sperr-Zellen strikt `max_depth == 0`), kurzes Ablaufdatum (`30–60d` für automatisches `0-RTT`-Grün, sonst `3–6` Monate) und sofortiger `2/3`-Widerruf.
  * **Strikte Kassen-Regel:** Automatisches Fremden-Grün gilt ausschließlich für echte BFT-Sperr-Zellen (**`N >= 7`**, max. `1` Verbund-Sprung, zyklenfrei, freie Verbund-Wahl) — **niemals stilles Fremden-Grün für einen `N = 1`-`humoco-sync`-Server**. Und **`EquivocationProof` / `ServerOffenderList` sticht immer jede Empfehlung**.

### 3.5 Baustein E — Rechtssicheres `0 €`-Wirtschaftsmodell (Typ A / B / C, null Protokoll-Clearing)

Die frühere Idee eines grenzüberschreitenden 70/30- oder Pro-Transaktions-Clearing-Geldtopfs entfällt ersatzlos (rechtlich hochproblematisch bzgl. BaFin/ZAG, EU-OSS-USt, e.V.-Gemeinnützigkeit und Buchhaltungsaufwand). Weil Start-Guthaben `95–99 %` der Weitergaben abdeckt und blinde Zell-Marken zu `0 €` zwischen Bündnis-Zellen ausgetauscht werden, genügen drei schlichte Betriebs-Typen außerhalb des Sperr-Kerns:

* **Typ A — Gemeinnützige & Vereins-Notar-Netze (`0 €` Clearing zwischen Betreibern):**  
  Jeder Verein betreibt seinen eigenen `10–50 €`-Server und vergibt über `POST /v1/stamp/issue` Mitglieds-/Vertrauens-Kontingente für seine eigenen Erstellungen und gelegentlichen `M == 0`-Nachporto-Fälle (finanziert lokal über Vereinsbeiträge, Spenden oder lokales Postfach-Abo). **Null Protokoll-Clearing, null BaFin-/USt-/e.V.-Risiko.**
* **Typ B — Kommerzielle Welt-Notar-Netze (Prepaid-Kontingente + feste B2B-Hosting-Rechnungen):**  
  Eine Genossenschaft oder GmbH verkauft nicht-einlösbare Prepaid-Marken-Kontingente im eigenen Namen und vergütet ihre Betreiber schlicht per fester quartalsweiser B2B-Hosting-Rechnung (gestützt durch die **bitgenau identischen `EpochFrozenSnapshot`-Zählungen in `GET /v1/status`** sowie `live_ingress_ratio` und `foreign_relay_share_pct`). Bei dauerhaft extremer Handels-Asymmetrie zwischen zwei Zellen erlauben die lokalen GCRA-Zähler eine schlichte bilaterale Hosting-Erhöhung (`cell_id -> custom_Q_day`) außerhalb des Protokolls.
* **Typ C — Vertrauens-Server & zensurresistente Einzelpersonen-Zellen:**  
  Private Vertrauens-Server vergeben ohne Verein oder Bank schlichte Freundes-Kontingente (oder finanzieren ihre Grundlast solidarisch per HuMoCo-Gutscheinen / Einzel-Beiträgen).

---

## 4. Die 5 aktualisierten Grundgesetze für HMNN v2+ (H1–H5)

1. **H1 — Strikte Trennung Data Plane / Control Plane (Port 443 HTTP/2 binär, 10 Routen, `N >= 4`/`7`, Relay-Prüfpflicht):**  
   Zahlungs-Locks laufen konsensfrei in 1 RTT einheitlich auf **Port 443 über HTTP/2** (optional HTTP/3) mit genau **10 blinden Notar-Server-Routen** (plus separatem Heimat-Marken-Endpunkt `POST /v1/stamp/issue`), dauerhaft offenen Keep-Alive-Verbindungen zwischen den `N - 1` Partnern, rein binärem Hot Path (`application/octet-stream`), proxy-tauglichem **`X-Hmnn-*`-`lock_sk`-Signatur-Header** (`±60s` Timestamp + 16B Nonce nur am Umschlag), **Group-Commit (`fdatasync`-Batching)**, **Ed25519-Batch-Verifikation** sowie `< 100 µs` Markenprüfung, schnellem **RAM-Vorab-Index (`locks[slot]`)**, **`1..=32`-Bündelung** mit **zwingender selbstständiger 4-Schritt-Prüfung durch jeden Geschwister-Server hinter dem Relay** (`POST /v1/lock`) und einheitlichem `POST /v1/peer/pulse` auf kanonischen `701 B LockEntry` (`humoco-proto`), komplett ohne eigenen S2S-Port oder P2P-QUIC-Transport. Die Control Plane nutzt eine einheitliche `2/3`-Mehrheit (`Roster_E`, Start-Minimum `N >= 4`, Produktiv-/Fremden-Minimum `N >= 7`, Zielgröße `10–25`, Deckel `<= 64`, `d = 0`), `roster_valid_until <= 180d`, `cell_mode` (`Active | Draining`), `key_suite: u8`, Wachstum ab `N = 1` via `max(1, min(4, floor((K - 1) / 3)))`, getrennten Entfern-/Hinzufüge-Deckel inkl. öffentlicher Ankündigungsfrist (**`7 Tage`** ohne Einzel-Veto gegen `>= 2/3`-Mehrheit; `0 Tage` bei `EquivocationProof`/freiwilligem Austritt), Trennung von `gov_sk`, `lock_sk` (`HotKeyRevocation`), `SwapGovKey` und Zell-`root_stamp_pub` + kurzlebigen `DelegationCert`s (`1–3` Monate, `0d`-Widerruf über `min_cert_seq`) sowie stündliches deterministisches `RosterHeartbeat` über `lock_sk` (volle Stunden; **kein** altes `Roster_E`-Heartbeat mehr nach Wechsel auf `Roster_{E+1}`).
2. **H2 — Ungeteiltes `S = 1`, Start-Guthaben (`+1 B`), blinde Zell-Marken (`0 B` Nullifier), 3 GCRA-Leckbecken, `0` PoW & `6`-Split-Limit:**  
   Kein Sub-Sampling (`N == K <= 64`), kein Live-Shard-Splitting, keine BLS12-381-Signaturen; Skalierung über parallele `network_id`-Zellen (`10–30 TB`, `CSPRNG`-Auswahl). `HmnnAnchorParams` (`network_id [32B] || creator_root_pub [32B] || retain_until_quarter [2B]` unter `HUMOCO_HMNN_ANCHOR_V1\0`, PQ-Reserve `HUMOCO_HMNN_ANCHOR_V2\0`) nutzt `HUMOCO_ROOT_MIG_AUTH_V1` unverändert für `depth == 0` (max. `1` `depth == 0` pro `anchor_id`). `MAX_HMNN_RETENTION_QUARTERS <= current_quarter + 44` (11 Jahre: max. 10 Jahre Laufzeit + 1 Jahr Reserve; zell-eigene Obergrenze optional in `Roster_E`). Jede Erstellung (`depth == 0`) verlangt `+1 B initial_allowance` (`127` oder `255`) und genau 1 blinde `CREATE`-Marke der **eigenen Heimat-Zelle** (`W_create = (initial_allowance + 1) * T(q)` mit `7d`-Quartals-Kulanz); im Alltag (`depth >= 1`, `95–99 %`) deckt das eingebaute Start-Guthaben `branch_allowance` (`+1 B` je Lock, stures `50/50`-Split `floor(M/2)`/`floor((M-1)/2)`, Erhaltungssatz, `63`-Mitinhaber-Isolation) alle Transaktionen marken- und heimatzell-frei bis `MAX_SPLITS_PER_PATH = 6` / `MAX_PATH_DEPTH = 256` / `16.384` Einträge. Bei `branch_allowance == 0` (`1–5 %`) klebt die App 1 blinde `POSTAGE`-Marke (`4/16/64/128`, ROS-sicheres Blind-Schnorr oder `RSABSSA` + `141B DelegationCert`, `+7d`/`+24h` Monats-Kulanz, `0 B` Nullifier-DB), geprüft gegen 3 flüchtige GCRA-Leckbecken (`Q_cell_day = 5.000` bzw. `custom_Q_day`, `server_share_bps <= 25 %`, `Q_global_day = 50.000`, `~200 KB` RAM). **`0` Proof-of-Work (`pow_nonce = 0`), `0 €` Clearing, null IP-Sperren.**
3. **H3 — `First-Write-Wins`, `HmnnEquivocationProof`-Schutz, 3-Schritt-`SnapshotEpoch` & `0-RTT`-Kasse:**  
   Normalbetrieb strikt `First-Write-Wins`. Treffen auf einem un-QC'ten Slot zwei verschiedene gültige `LockEntry`s ein, geht der Slot deterministisch in `Conflict(min_entry, max_entry)` und blockiert Kindausgaben bis zur `CommitQc`-Heilung (außer bei `DualQcLocked`). Ein in Epoche `E` via `CommitQc_E` geheilter Server liefert nur `CommitQc_E` aus und unterschreibt in derselben Epoche `E` **niemals** eine zweite `FirstWrite`-Quittung für einen anderen `entry_hash` (`HmnnEquivocationProof`). Heiß signierte `EpochFrozenSnapshot(E)` laufen **monatlich (`30d`) oder gezielt bei Bedarf** in 3 Schritten (`slotE`/`slotE1`-Trennung → `60s` Delta & `Heal-Before-Sign` → 256-Töpfe-`8 KB`-Anti-Entropy + **zweiteilige** Streaming-Prüfsumme `locks_digest` + `accounting_digest` → `POST /v1/peer/pulse`); `Tip-Only CommitQc` + frischer Widerrufsstand (**`<= 24h`**) ermöglichen `0-RTT`-Offline-Kassen-Grün.
4. **H4 — Entkoppelter Aufräum-Deckel, gedeckeltes Keepalive & festes `48h`-`roster_stalled`:**  
   - **Aufräumen:** `min(local_utc, signed_roster_ts) > retain_until_quarter_end + 31d` (`RETENTION_PURGE_GRACE_SECS (30d) + PURGE_CLOCK_SKEW (1d)` — niemals Rückfall auf rohes `local_utc`).  
   - **Keepalive & Stall-Schreibsperre (entkoppelt von `30d`-Snapshot-Epoche!):** `RosterHeartbeat` (`>= Q` heiße `lock_sk`s auf vollen Stunden) schiebt `signed_roster_ts` automatisch weiter, **jedoch maximal bis `roster_valid_until`** (und `ts <= local_utc + 900s` / `15 Min.`). Gilt `local_utc > signed_roster_ts + 48h (ROSTER_STALL_TIMEOUT) + 15 Min.` oder `local_utc + 15 Min. < signed_roster_ts`, geht der Node in `roster_stalled` (`HTTP 503` lesend, bei Rückkehr von `>= Q` Servern **wiederaufnehmbar**).
5. **H5 — `S = 1`-native Crash-/VM-Rollback-Festigkeit, Shadow-Warm-Up & transparente `GET /v1/status`-Metriken:**  
   Group-Commit (`fdatasync`-Batching) vor jeder `HmnnShardReceipt`-Ausgabe + atomarer `SigningState(write_seq, count, XOR)`-Check + **externer VM-Rollback-Stempel** `(epoch_id, write_seq, signing_state_hash)` in `POST /v1/peer/pulse` und Deltas, gegen `>= Q - 1` Nachbarn bei jedem Neustart geprüft (Goldene Regel: *Lock-Volume niemals aus Backup wiederherstellen!*). Intakte Neustarts nutzen paralleles `target_seq`-HTTP/2-Catch-up + **Shadow-Warm-Up** unter Dauerlast (umgeht Leckbecken-Ablehnungen immer); echte Rollbacks gehen in `Self-Freeze` bis zum nächsten `EpochFrozenSnapshot(E)`. `EpochFrozenSnapshot(E)` liefert deterministische, auf allen `N` Servern bitgenau identische Bestandszahlen für optionalen Typ-B-Hosting-Abgleich. Bei Vorsatz greifen SST V5 + `HmnnEquivocationProof` + WoT-Sozialhaftung.

---

## 5. Eingefrorener Alt-Code: KISS-Streichliste & gesicherter Bug-Speicher

### 5.1 Was gegenüber den 33 Alt-Dokumenten im `v1-archive`-Stand ersatzlos entfällt
* `PROVISIONAL` (`Class 1`, `N < 20`), `VerifiedInheritedCut`, `TABLE_PROVISIONAL_HMC_LOCKS` & `min(H_canon)`-Merge
* Komplexes 2.700-LoC-Netzwerk-Thermometer-Beiwerk (24h/28d-Mediane, 28d-Lese-Thermometer, Quartil-/Zipf-Dämpfer, Netz-Merge-Reseed, Pillar-2-Quota-Betrugsbeweise) — ersetzt durch Start-Guthaben (`branch_allowance`), blinde Zell-Marken (`0 B` Nullifier) und `3` flüchtige GCRA-Leckbecken (`~200 KB` RAM)
* `65.536` Per-Output-Sharding & Live-Shard-Splitting (`S = 1 -> 4 -> 16`) sowie BLS12-381-Doppelsignatur-Pläne
* `LiveSlotOccupancy::Unoccupied`-Preflights (`NODE-003`) & 30s-Wallet-`T0`-Regel
* Unbegrenzter 25s-Einzel-Node-Freeze (`freeze_source_shard`), eigener Server-zu-Server-Port, QUIC-P2P-Transport-/Gossip-Overlay (`> 4.600 LoC` gespart) & doppelte R02/R03-Sync-Pfade
* Stündliche F2F-Presence-Heartbeats, 24h-Argon2d-Ticket-Mining, drei überlappende Präsenz-Uhren, 728-LoC-`NetworkClock`, 2.077-LoC-Web-UI-Schreib-Dashboard, grenzüberschreitender 70/30-Geldtopf & exakte Millisekunden-TTLs

### 5.2 Sechs am archivierten v1-Code verifizierte Alt-Bugs (nicht in HMNN v2+ übernehmen!)
1. `daemon.rs:1658-1661`: `total == 1 && remote.is_empty()` setzt den Shard bei Eclipse selbst auf `Ready` (verletzt `DEC-057`).
2. `daemon.rs:2304` (R03): `max_class.max(class)` erlaubt einem einzigen byzantinischen Peer eine Class-2-Eskalation ohne Support-Digest-Prüfung.
3. `install.rs:333-336`: Abbruch bei lokalem Class-1-Lock ohne Mainland-Eintrag erzeugt Insel-Merge-Deadlock.
4. `recovery.rs:63-112`: 25-Sekunden-Schreib-Freeze pro Quelle erlaubt `~93 %` Schreib-DoS durch 1 bösen Peer.
5. `clock.rs:33` / `transport.rs:4404`: `45s`-Deadband erlaubt `88s` Drift (> `60s` TTL-Puffer) + Catch-22 bei >60s Heartbeat-Drop.
6. `signing.rs:392-394`: Skalarer `generation`-Vergleich übersieht Rollback, sobald der zurückgesetzte Node den veralteten Checkpoint-Zähler überholt.

### 5.3 Wiederverwendbare Bausteine aus `v1-archive`
* **Gut wiederverwendbar (Infrastruktur & `redb`-Kern):**
  - `crates/humoco-node/src/storage/db/snapshot.rs` (`SnapshotCuts`): Kurzlebige MVCC-Lese-Schnappschüsse mit striktem Seiten-Cursor (`48 KiB`/Seite) als Basis für fortsetzbare Zellen-Erstkopien.
  - `crates/humoco-node/src/storage/db/signing.rs` (`SigningState`): Atomare Konsistenz-Prüfung `(generation, count, XOR-Fingerprint)` + dauerhafter `corrupt`-Latch beim Neustart (umgestellt von BLAKE3 auf SHA-256 + erweitert um den externen VM-Rollback-Stempel nach `H5`).
  - `crates/humoco-node/src/alert/mod.rs` (`AlertDispatcher`): Webhook-Versand mit `24h`-Cooldown-Schutz gegen Alarm-Flut.
  - `crates/humoco-node/src/api/` (`axum`-Grundgerüst, `health.rs`, `metrics.rs`, `system_stats.rs`, Semaphore gegen Festplatten-/Sync-Überlastung) sowie `cli.rs`, `config.rs`, `deploy/` (Docker, Systemd, Nginx, Caddy, Prometheus).
* **Bewusst NICHT wiederverwenden:** BLAKE3-`L2LockEntry` / `LiveStateProof`, eigener S2S-Port / QUIC-P2P-Transport (`> 4.600 LoC`), `65.536`-Sharding, `freeze_source_shard` (`25s`-DoS-Risiko), `PROVISIONAL`-Insel-Merges sowie altes `RollingQuotaCounter`-/`PoW`-Ticket-Mining.

---

## 6. Null-Kollisions-Checkliste für Phase 2 (`Core` & `App`) & 5-Schichten-Verifikation

### 6.1 Core- & App-Schnittstellen für den späteren Einbau (nach Meta-Repo `ADR-001` §3/§4)
* **`humoco-proto/src/hmnn/`:** Additiv unter `#![forbid(unsafe_code)]`, Pure-Rust, `wasm32`-sauber (`HmnnAnchorParams`, `branch_allowance` 50/50-Vererbungsfunktion, `DelegationCert` [141 B], `AlliedCellEntry` [70 B], ROS-sicheres Blind-Schnorr bzw. `RSABSSA` `StampAttachment`, `HmnnEquivocationProof`, `HotKeyRevocation`, `SwapGovKey`, `FederationDirectory`, `RosterHeartbeat`, `key_suite: u8`).
* **`human-money-core`:**
  - Genau ein internes `enum L2Anchor { SyncLock(AnchorManifest), Hmnn(HmnnAnchorParams) }` hinter 2 Funktionen in `l2_gateway.rs` (inkl. aktiver `0..=k`-Re-Attestierung und striktem Verbot eines Rang-1-/Rang-2-Fallbacks; `pow_nonce = 0`).
  - `TransactionBundle` (`schema_version = 2` Anti-Schmuggel-Regel, inkl. optionaler `Tip-Only CommitQc`-/`Roster`-Header-Kette für `0-RTT`-Offline-Kassen), `PayloadType::Generic("hmnn-signing-request+v1")`, `CURRENT_BACKUP_FORMAT_VERSION = 2` (inkl. `backup_ops.rs` Sibling-Merge, `maintenance.rs` Manifest-GC, `reconciliation.rs` Post-Restore-Probing, `l2_intent.rs`).
  - Single-Backend-L2-Coin-Selection + 3-Zeilen-Empfangs-Guard gegen gemischte `[Sync-Lock + HMNN]`-Bündel (`1 L2-Backend + Offline N=0` bleibt gültig). **`l2_finalized_hops` (`FinalizedHopEntry`) und Core-Grundregeln 1–5 bleiben unverändert.**
* **`human-money-app`:**
  - Alle 5 App-L2-Pfade (`checkout/dispatch.rs`, `checkout/execute.rs`, `checkout/precommit.rs` `OwnedGreenCheckout`, `intent_reconciliation.rs`, `l2_anchor_service/static_reconcile.rs` + `vouchers.rs`/`preflight.rs`) sauber verdrahten; dauerhafte Bündel-Validierungsfehler in `verify_bundle_l2_precommit` (inkl. gemischtem L2-Reject) auf `PostDispatchOutcome::Handled` abbilden (kein POST-ETag-Hänger); identische Ampel (`Green`/`Yellow`/`Red`), 1 schlichte Backend-Einstellung (`CSPRNG`-Spurwahl beim Erstellen, 1 einheitlicher binärer HTTP/2-Notar-Netz-Client für gebündelte `1..=32` `POST /v1/lock/quorum`-Aufrufe [`application/octet-stream`, `95–99 %` direkt an schnellen zufälligen Relay-Node bei `branch_allowance > 0`; bei `depth == 0` oder `M == 0` vorab `~50 ms` `POST /v1/stamp/issue` bei beliebigem erreichbaren Ausgabe-Server der Heimat-Zelle + Relay-Failover ohne Marken-Verfall], `2–3`-Node-Hintergrundabgleich, lokale `path_split_count`- & `branch_allowance`-Coin-Selection inkl. Aufrundungs-Hinweis ab Split 4–5 & Stückelungs-Hilfe beim Erstellen).
  - **Gemischte Wallets (`B7`):** Automatische Münzauswahl bevorzugt sortenreine Töpfe und teilt bei Bedarf in **zwei getrennte Teilzahlungen** (`Online-Postfach` vs. `Notar-Netz`) auf; die manuelle Auswahl blockiert das Mischen beider Online-Backends im selben Bündel mit einem kurzen Alltagshinweis (`1 L2-Backend + Offline N = 0` bleibt in einem Bündel zulässig mit ehrlicher Gelb-Ampel).
  - **Nachporto bei `branch_allowance == 0` ohne Sender-Zellenkonto (`B9`):** Beim Bezahlen/Annehmen übernimmt der Empfänger bzw. Händler das Nachporto über seine eigene Zelle; haben beide kein Zellen-Konto, läuft der Schein regulär als **Offline-Gelb** weiter und der nächste Teilnehmer mit verbündeter Zelle holt alle bis dahin angefallenen Offline-Schritte gebündelt mit einer gemeinsamen Nachporto-Marke (bis `32` Einträge je Paket) nach. Option 2 (anonymer Mikro-Briefmarken-Erwerb ohne Zellen-Konto) ist nach KISS bewusst verworfen.
* **`humoco-web-of-trust`:**
  - `ServerOffenderList` (`ADR-10`) um die Validierung und Aufnahme von `HmnnEquivocationProof` erweitern (0 Cross-Repo-Abhängigkeiten bleiben gewahrt).
* **`humoco-sync`:**
  - **0 Änderungen** (kein Relay-/Proxy-Code, kein SSRF-Risiko, keine Kopplung an HMNN-Zellenlisten).

#### 6.1a App-UX & verbindliche Alltags-Benennung (5 Sprachen)
Im Standard-UI der App (alle 5 Sprachen DE/EN/ES/FR/IT; Umstellung von `human-money-app/docs/UX_GLOSSARY.md` und den 5 Sprachdateien ist als separater App-Task vorgemerkt) gelten folgende verständliche Alltagsbegriffe:

| Konzept | DE | EN | ES | FR | IT |
|---|---|---|---|---|---|
| **Einzelner `humoco-sync`-Server** *(löst „Sync-Dienst“ ab; kurz „Postfach“)* | **Online-Postfach** | **Online Mailbox** | **Buzón online** | **Boîte en ligne** | **Casella online** |
| **Mehr-Server-Zelle (`human-money-node` / HMNN v2+, z. B. „Global-1“)** | **Notar-Netz** | **Notary Network** | **Red notarial** | **Réseau notarial** | **Rete notarile** |

* **Klare Kommunikation je Konzept:**
  - **Online-Postfach:** Zum Synchronisieren von Nachrichten, Sicherungen und Kontakten zwischen den Teilnehmern. Bei der Gutschein-Absicherung offen kommunizieren: *1 Server – Vertrauen in diesen Betreiber nötig, ideal fürs eigene Umfeld / den Verein.*
  - **Notar-Netz:** Mehrere unabhängige Server prüfen gemeinsam gegen Doppelausgaben – *kein Vertrauen in einen einzelnen Betreiber nötig (ideal auch für Fremde & höhere Beträge).*
  - **Pflicht-Abgrenzung in `?`-Hilfen & Tooltips:** Klar herausstellen, dass hinter dem **Notar-Netz** mehrere unabhängige Server als automatische technische Zeugen stehen (kein rechtlicher Notar — strikte Trennung zur bestehenden menschlichen Mitzeichner-Rolle `voucher.role.notary` = „Notar“).
* **Auswahl beim Gutschein-Erstellen (Simple Mode):**
  1. **Online-Postfach** *(1 Server – einfach im eigenen Umfeld)*
  2. **Notar-Netz** *(mehrere unabhängige Server – auch für Fremde & höhere Beträge)*
  3. *(Optional: **Nur offline** – ohne Server)*

### 6.2 Verbindlicher 5-Schichten-Verifikations-Stack bei Reaktivierung
1. **Geschlossene Kombinatorik & Hardware-Physik** (`math.comb` + Bytes/CPU/IOPS/TB-pro-Jahr).
2. **Kalibriertes TLA+ / Exhaustive Model Checking** (inkl. Pflicht-`calib_*`-Gegenbeispielen).
3. **Diskrete Ereignis-Simulation** (Netz-Partitionen, Stall-Fences, Cold-Restart-Churn, `target_seq`-Catch-up).
4. **Spieltheorie & Sybil-Ökonomie** (Beitrittskosten, Abkühlzeit, Start-Guthaben `branch_allowance`, Zell-Marken + 3 GCRA-Leckbecken, `0` PoW, SST V5, `HmnnEquivocationProof`).
5. **Deterministic Simulation Testing (DST)** + `cargo mutants` / Fuzzing ab Tag 1 der HMNN-v2-Implementierung.

---

## 7. Stand vor Phase-2-Start, 2-stufiger Umsetzungsplan & bewusste KISS-Abgrenzungen

1. **Verbindliche Architektur & Spezifikation ([`docs/SPEC.md`](SPEC.md) + [`docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md`](../../docs/plans/HMNN_V2_ANTI_SPAM_AND_INCENTIVES_PLAN.md)) — ✅ Erstellt & abgeglichen (`2026-12-15`):**
   * Vollständige englische Spezifikation (8 Kapitel) mit allen exakten Byte-/Signatur-Layouts, Domain-Tags, 10 HTTP/2-Notar-Routen + blinder Marken-Ausgabe (`POST /v1/stamp/issue`), `X-Hmnn-*`-Partner-Authentifizierung, 3-Schritt-`EpochFrozenSnapshot` samt 256-Töpfe-Anti-Entropy (`8 KB`) & Shadow-Warm-Up, vollständigem `redb`-Schema und KAT-/Abnahme-Checkliste.
2. **Alle Protokoll-Festwerte — ✅ Abgeschlossen (`2026-12-15`):**
   * `M_root = 127` (optional `255`), stures `50/50`-Split (`floor(M/2)`/`floor((M-1)/2)`), `T(q) ∈ {1, 2, 3, 4}` (monoton am Quartalswechsel), `POSTAGE {4, 16, 64, 128}` / `CREATE {128, 256, 512, 1024}`, ROS-sicheres Blind-Schnorr (`Ristretto255`, alt. `RSABSSA`) + `141B DelegationCert` (`1–3` Monate, pre-rolled ab Tag 25, `server_share_bps <= 2500`), `+7d` Vormonat / `+24h` Folgemonat, `Q_cell_day = 5.000` (Burst `10.000`), `Q_global_day = 50.000` (Burst `100.000`), `70B` Föderations-Einträge (`500` Zellen = `35 KB`), **`0` PoW**, `MAX_SPLITS_PER_PATH = 6` einheitlich L1/L2, `7d` Ankündigungsfrist, `1h` deterministischer Herzschlag, `24h` `0-RTT`-Frische, `ROSTER_STALL_TIMEOUT = 48h`, `15m` Live-Uhren-Toleranz vs. `1d` Lösch-Toleranz.
3. **2-stufiger Umsetzungsplan für Phase 2 (`ADR-001`):**
   * **Stufe 1 — Start-Guthaben-Kern:** `+1 B` `initial_allowance` (`depth == 0`) / `branch_allowance` (`Lock-DB`), I/O-freie `50/50`-Vererbungsfunktion in `humoco-proto` / `human-money-node`, lokaler Heimat-Zugang für `depth == 0` und seltene `M == 0`-Nachladungen sowie erschöpfende Property-Tests über Split-/Hop-Bäume (`6` Splits × `256` Tiefe: Erhaltungssatz + 1-€-Saboteur-Isolation).
   * **Stufe 2 — Zell-Marken-Bündnis (inkl. Relay-Prüfpflicht):** Föderations-Verzeichnis um `70B`-Einträge & `141B DelegationCert` erweitern; ROS-sicheres Blind-Schnorr (bzw. `RSABSSA`) + Key-Tweaking; Relay leitet `(Bündel, StampAttachment)` 1:1 per `POST /v1/lock` weiter, jeder Geschwister-Server verifiziert selbstständig (`Idempotenz → Fail-Fast → Start-Guthaben → 3 GCRA-Leckbecken → atomarer Commit`); Wallet stempelt nur bei `required_postage > 0` in 1 RTT bei der Heimat-Zelle und handhabt Relay-Failover sowie `429`-Retries ohne Markenverlust.
4. **Verbleibende Umsetzungs-Vorbereitungen vor dem Phase-2-Code-Start:**
   * *Optional direkt vorziehbar in `human-money-core`:* `CONSOLIDATION_ZONE_THRESHOLD = 32` (sauber getrennt vom Split-Limit) + einheitliches Layer-1-Limit `MAX_SPLITS_PER_PATH = 6` verankern (Mittig-Teilen bereits fertig in `coin_selection.rs`) sowie Stückelungs-Hinweis in `TODO.md` vormerken.
   * *Vor Phase-2-Code-Start:* Operator-CLI-Detailablauf & das deterministische Simulations-Testnetz (DST) für eine 7er-Zelle ausarbeiten.
5. **Erweiterung des formalen Zustandsraum-Prüfers (`TLA+`):** Run 0–4 aus §2.4 vor Umsetzung erweitern um `N = 1..3`-Wachstum (`max(1, ...)`), getrennte Entfern-/Hinzufüge-Deckel + transparente `7d`-Ankündigungsfrist (ohne Einzel-Veto), `HotKeyRevocation`/`SwapGovKey`, `RosterHeartbeat` mit `roster_valid_until`-Deckel & `48h`-`roster_stalled`, externen VM-Rollback-Stempel, `target_seq`-Catch-up/Shadow-Warm-Up, `Tip-Only 0-RTT CommitQc` sowie den **`branch_allowance`-Erhaltungssatz (`50/50`-Split)** unter Konflikt-Heilung.
6. **Bewusst NICHT als Start-Pflicht (spätere optionale Kür nach KISS):**
   * *Quorum-signierte 64-MB-Stücklisten (`SnapshotManifest`) für Erstkopien:* Erst ab `> 100 GB` Zellgröße sinnvoll; für junge Zellen reicht ein fortsetzbarer HTTPS-Stream.
   * *Eigenes Shamir-Secret-Sharing im Node-CLI:* Bewusst weggelassen; klare Betriebs-Empfehlung für Vorstands-Tresor / Standard-Tools reicht.
   * *Zustandslose `C2SP tlog-witness`-Zeugen:* Spätere optionale Härtung; die hier festgelegte Kombination aus `branch_allowance`, ROS-sicheren blinden Zell-Marken und `FederationDirectory` reicht für Phase 2 vollständig aus.
