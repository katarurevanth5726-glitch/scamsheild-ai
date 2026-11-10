# SCAMSHIELD AI — SOURCE RELIABILITY MODEL
## Empirical Evaluation, Laplace Bayesian Smoothing & Feed Governance

### 1. Architectural Philosophy
ScamShield AI never assigns permanent trust to a threat intelligence provider merely because it is well-known or established. All source feeds are continuously evaluated against observed empirical performance telemetry recorded in the `feed_sources` collection.

### 2. Tracked Metrics
For every registered provider, the engine monitors:
* **Confirmed Detections ($C$):** Number of indicators independently corroborated or validated in real-world detections.
* **False Positives ($F$):** Verified benign indicators wrongly attributed to the source.
* **Invalid Indicators ($I$):** Syntax errors or unparseable items failing normalizers.
* **Total Ingested ($N$):** Lifetime indicator candidate volume.
* **Availability Rate ($A$):** Ratio of successful network fetch polls to total scheduled cycles.
* **Freshness Consistency:** Adherence to configured polling intervals.

### 3. Empirical Mathematical Scoring Model
To avoid volatility when indicator volumes are small, ScamShield AI uses a Bayesian Laplace smoothing prior ($w_{prior}, \mu_{prior}$):

$$\text{Accuracy} = \frac{C + w_{prior} \cdot \mu_{prior}}{C + F + w_{prior}}$$

$$\text{ValidityRate} = \max\left(0, 1 - \frac{I}{\max(1, N)}\right)$$

$$\text{AvailabilityRate} = \frac{\text{successfulPolls}}{\max(1, \text{totalPolls})}$$

The composite **Source Reliability Score** ($R \in [0.05, 0.99]$) is computed as:

$$R = 0.50 \times \text{Accuracy} + 0.30 \times \text{ValidityRate} + 0.20 \times \text{AvailabilityRate}$$

### 4. Reliability Tiers & Default Priors
| Tier | Score Range | Operational Policy |
| :--- | :--- | :--- |
| **`HIGH`** | $0.85 \le R \le 0.99$ | Indicators treated as high confidence; single-feed verified status eligible if provider signs payload. |
| **`MEDIUM`** | $0.60 \le R < 0.85$ | Standard weight; requires multi-source corroboration for automated promotion. |
| **`LOW`** | $0.05 \le R < 0.60$ | Deprecated weight; indicators classified as `SUSPICIOUS` until external verification. |
| **`SUSPENDED`** | $R = 0.00$ | Administratively paused; feed indicators ignored for active scanner matching. |

#### Baseline Feed Priors
* `urlhaus`: $\mu = 0.92, w = 10$
* `threatfox`: $\mu = 0.88, w = 10$
* `phishunt`: $\mu = 0.82, w = 10$
* `spamhaus_drop`: $\mu = 0.95, w = 15$
* `phishing_database`: $\mu = 0.70, w = 8$
* `tweetfeed`: $\mu = 0.65, w = 5$

### 5. Administrative Suspension & Governance
Administrators can suspend degrading or misbehaving feeds via:
* `POST /api/admin/sources/status` with `{ "sourceId": "source_key", "action": "SUSPEND", "reason": "High false positive rate" }`.
* Suspended feeds preserve complete historical provenance and attribution on past records while immediately preventing new unvetted ingestion.

