# SCAMSHIELD AI — FEED FAILURE HANDLING & RECOVERY RUNBOOK

**Service:** `web/services/feed-fetcher.service.mjs`, `web/services/scheduler.service.mjs`  
**Purpose:** Resilient error categorization, exponential backoff, and state preservation during provider outages.  

---

## 1. Error Categorization & Retry Policy

| Error Code | HTTP Status | Cause | Retryable? | Behavior |
| :--- | :---: | :--- | :---: | :--- |
| `RATE_LIMITED` | **429** | Upstream provider request quota exceeded | **Yes** | Back off using `Retry-After` header or wait for next interval; do NOT repeatedly query |
| `AUTH_FAILED` | **401 / 403** | Expired, revoked, or invalid API key | **No** | Mark feed `DEGRADED`, notify admin, pause retries to prevent account banning |
| `NOT_FOUND` | **404** | Feed endpoint moved or deprecated | **No** | Mark feed `FAILED`, do not retry until endpoint URL is updated |
| `SERVER_ERROR` | **5xx** | Provider upstream server or proxy failure | **Yes** | Exponential backoff with jitter (up to 2 retries), then pause until next interval |
| `TIMEOUT` | **504 / 0** | Connection or read timeout ($> 30\text{s}$) | **Yes** | Abort request via `AbortSignal`, record attempt, retry on next interval |
| `PAYLOAD_TOO_LARGE` | **N/A** | Response size exceeds 50MB safety limit | **No** | Abort download, log safety violation, protect server memory |
| `INVALID_CONTENT_TYPE`| **N/A**| HTML error page returned instead of JSON/CSV | **No** | Reject payload, log provider error |

---

## 2. Exponential Backoff with Jitter

For retryable errors (HTTP 5xx, timeouts), the fetcher applies exponential backoff with randomized jitter:
$$\text{delay} = \text{baseDelay} \times 2^{\text{attempt} - 1} + \text{jitter}$$
- `baseDelay`: 500ms
- `maxRetries`: 2 attempts
- Jitter: Uniform random float between 0 and $0.5 \times \text{baseDelay}$

---

## 3. Preservation of Last Successful Synchronization

When an upstream feed fails:
1. `lastAttemptedAt` is updated to record the failure time.
2. `consecutiveFailures` counter is incremented by 1.
3. `lastError` is sanitized and logged.
4. **CRITICAL INVARIANT**: `lastSuccessfulSync` and `lastSuccessfulFetch` timestamps are **NEVER** overwritten by a failed run. They preserve the exact timestamp of the last known valid feed state.
5. The feed's freshness status transitions from `FRESH` $\rightarrow$ `DEGRADED` $\rightarrow$ `STALE` $\rightarrow$ `OFFLINE` according to the duration of the outage.

