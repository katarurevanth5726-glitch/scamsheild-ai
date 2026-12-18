# SCAMSHIELD AI — FEED SCHEDULING & INTERVAL CONFIGURATION

**Service:** `web/services/scheduler.service.mjs`  
**Configuration Target:** `feed_sources` collection in MongoDB Atlas  

---

## 1. Approved Public Feed Schedules

Refresh intervals are configured to balance threat freshness against provider rate limits and bandwidth constraints:

| Feed Source | Refresh Interval | Schedule Cadence | Expected MIME Type | Primary Threat Indicators |
| :--- | :---: | :---: | :--- | :--- |
| **Phishunt** | 60 minutes | Hourly | `application/json` | Active phishing domains & URLs |
| **Phishing.Database** | 360 minutes | 6 Hours | `text/plain` | High-volume active phishing domains |
| **TweetFeed** | 60 minutes | Hourly | `text/csv` | Real-time social threat telemetry |
| **abuse.ch URLhaus** | 60 minutes | Hourly | `application/json` | Malware distribution URLs & droppers |
| **abuse.ch ThreatFox** | 60 minutes | Hourly | `application/json` | Botnet C2, hashes, and indicators |
| **Spamhaus DROP** | 720 minutes | 12 Hours | `application/json` | Hijacked & cybercriminal CIDR ranges |

---

## 2. Dynamic Schedule Management

Administrators can inspect and adjust refresh intervals dynamically without restarting the server:

### Updating an Interval via API:
```http
POST /api/admin/feed-interval
x-admin-key: <ADMIN_API_KEY>
Content-Type: application/json

{
  "sourceId": "phishunt",
  "intervalMinutes": 120
}
```

### Enabling / Disabling Feeds:
```http
POST /api/admin/feed-toggle
x-admin-key: <ADMIN_API_KEY>
Content-Type: application/json

{
  "sourceId": "tweetfeed",
  "active": false
}
```

---

## 3. Production Activation Safety Flag

By default, background automatic polling is **disabled** to prevent unauthorized data collection during development and testing:
- **Environment Variable**: `ENABLE_BACKGROUND_SCHEDULER=true`
- When omitted or set to `false`, the scheduler operates in passive mode: on-demand manual synchronizations (`/api/admin/feed-sync` or CLI scripts) function normally, while background intervals remain dormant.

