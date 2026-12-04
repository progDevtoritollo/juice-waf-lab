# OpenObserve queries

In OpenObserve, choose **Logs**, select the `default` organization and a stream,
then enable SQL mode. Set a time range, for example **Last 15 minutes**.

## Stream: `waf_events`

```sql
SELECT _timestamp, host, method, uri, http_status, rule_ids, rule_messages, transaction_id
FROM waf_events
WHERE waf_decision = 'blocked'
ORDER BY _timestamp DESC
```

```sql
SELECT rule_ids, COUNT(*) AS matches
FROM waf_events
GROUP BY rule_ids
ORDER BY matches DESC
```

```sql
SELECT _timestamp, uri, rule_ids, http_status
FROM waf_events
WHERE str_match(uri, '/socket.io/')
ORDER BY _timestamp DESC
```

## Stream: `http_traffic`

```sql
SELECT _timestamp, host, method, uri, http_status, request_id
FROM http_traffic
ORDER BY _timestamp DESC
```

```sql
SELECT host, http_status, COUNT(*) AS requests
FROM http_traffic
GROUP BY host, http_status
ORDER BY requests DESC
```

```sql
SELECT _timestamp, host, method, uri, http_status
FROM http_traffic
WHERE str_match(uri, 'labcheck-')
ORDER BY _timestamp DESC
```

**Important:** These are ready-to-run queries, not an automatically created
visual dashboard. Create and save your own dashboard panels in the UI only
after the data stream is verified. `rule_ids` is a comma-separated string;
rule count queries currently group rule combinations, not individual rules.
