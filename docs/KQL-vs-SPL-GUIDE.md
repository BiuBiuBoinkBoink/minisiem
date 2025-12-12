# KQL vs SPL: Query Language Comparison

## Overview

**SPL (Search Processing Language)** is Splunk's query language.
**KQL (Kibana Query Language)** is Elastic's simplified query language for Kibana.

Both do the same job: search, filter, and analyze logs. But the syntax is different.

This guide will help you translate between the two and understand Kibana's query capabilities.

---

## Quick Comparison Table

| Task | Splunk (SPL) | Kibana (KQL) |
|------|--------------|--------------|
| Basic search | `error` | `error` |
| Field equals | `status=404` | `status: 404` or `status: "404"` |
| AND logic | `status=404 user=admin` or `status=404 AND user=admin` | `status: 404 and user: admin` |
| OR logic | `status=404 OR status=500` | `status: 404 or status: 500` |
| NOT logic | `NOT status=404` | `not status: 404` |
| Wildcard | `user=admin*` | `user: admin*` |
| Field exists | `status=*` | `status: *` |
| Field doesn't exist | `NOT status=*` | `not status: *` |
| Range | `status>=400 status<500` | `status >= 400 and status < 500` |
| Multiple values | `status IN (404, 500, 503)` | `status: (404 or 500 or 503)` |

---

## 1. Basic Searches

### Simple Text Search

**Splunk:**
```spl
error
```

**Kibana:**
```kql
error
```

Both search for the word "error" in any field.

---

### Field-Value Search

**Splunk:**
```spl
status=404
event.code=4625
source_ip=192.168.1.100
```

**Kibana:**
```kql
status: 404
event.code: 4625
source.ip: "192.168.1.100"
```

**Key difference:** Splunk uses `=`, Kibana uses `:`

---

## 2. Logical Operators

### AND

**Splunk:**
```spl
status=404 user=admin
# OR explicitly:
status=404 AND user=admin
```

**Kibana:**
```kql
status: 404 and user: admin
```

**Note:** In KQL, you must explicitly use `and`. Implicit AND doesn't work like SPL.

---

### OR

**Splunk:**
```spl
status=404 OR status=500 OR status=503
```

**Kibana:**
```kql
status: 404 or status: 500 or status: 503

# Shorter syntax:
status: (404 or 500 or 503)
```

---

### NOT

**Splunk:**
```spl
NOT status=200
status!=200
```

**Kibana:**
```kql
not status: 200
```

---

### Complex Logic (Grouping)

**Splunk:**
```spl
(status=404 OR status=500) user=admin
```

**Kibana:**
```kql
(status: 404 or status: 500) and user: admin
```

---

## 3. Wildcards and Pattern Matching

### Wildcards

**Splunk:**
```spl
user=admin*
user=*admin
user=*admin*
```

**Kibana:**
```kql
user: admin*
user: *admin
user: *admin*
```

**Both use `*` for wildcards.**

---

### Regex

**Splunk:**
```spl
| regex user="^admin[0-9]+$"
```

**Kibana:**
Kibana KQL doesn't support regex directly. Use **Lucene syntax** instead:

Switch to Lucene in Kibana (there's a toggle in the search bar), then:
```lucene
user: /admin[0-9]+/
```

Or use **filters** with regex in advanced mode.

---

## 4. Field Existence

### Check if Field Exists

**Splunk:**
```spl
status=*
```

**Kibana:**
```kql
status: *
```

---

### Check if Field Does NOT Exist

**Splunk:**
```spl
NOT status=*
```

**Kibana:**
```kql
not status: *
```

---

## 5. Numerical Comparisons

### Greater Than / Less Than

**Splunk:**
```spl
status>=400 status<500
response_time>1000
```

**Kibana:**
```kql
status >= 400 and status < 500
response_time > 1000
```

---

### Range Query

**Splunk:**
```spl
response_time>=100 response_time<=500
```

**Kibana:**
```kql
response_time >= 100 and response_time <= 500
```

---

## 6. Time-Based Searches

### Splunk: earliest/latest

**Splunk:**
```spl
index=web earliest=-1h latest=now
event.code=4625 earliest=-24h
```

**Kibana:**
In Kibana, use the **Time Picker** in the UI (top-right corner). You can also use `@timestamp`:

```kql
event.code: 4625 and @timestamp > "now-1h"
event.code: 4625 and @timestamp > "now-24h"
```

---

## 7. Aggregations and Statistics

### Splunk: stats, timechart, etc.

**Splunk:**
```spl
index=web status=404
| stats count by source_ip
| timechart count by status
| top 10 user
```

**Kibana:**
Kibana doesn't use a "pipe" syntax like Splunk. Instead:
1. Write your filter in KQL: `status: 404`
2. Use **Visualizations** or **Lens** to create aggregations:
   - Count by `source.ip`
   - Time series chart
   - Top N by user

For raw aggregations, use **Elasticsearch Query DSL** via **Dev Tools → Console**:
```json
GET winlogbeat-*/_search
{
  "query": {
    "match": {
      "event.code": 4625
    }
  },
  "aggs": {
    "failed_logins_per_user": {
      "terms": {
        "field": "winlog.event_data.TargetUserName.keyword",
        "size": 10
      }
    }
  }
}
```

---

## 8. Common Security Queries

### Failed Login Attempts (Windows)

**Splunk:**
```spl
index=windows EventCode=4625
| stats count by TargetUserName
```

**Kibana:**
```kql
event.code: 4625
```

Then create a visualization:
- **Type:** Data table
- **Rows:** `winlog.event_data.TargetUserName.keyword`
- **Metrics:** Count

---

### Logins from Specific IP

**Splunk:**
```spl
EventCode=4624 IpAddress=192.168.1.50
```

**Kibana:**
```kql
event.code: 4624 and source.ip: "192.168.1.50"
```

---

### Multiple Failed Logins (Brute Force Detection)

**Splunk:**
```spl
EventCode=4625
| stats count by TargetUserName, IpAddress
| where count>5
```

**Kibana:**

1. Search: `event.code: 4625`
2. Create visualization:
   - **Type:** Data table
   - **Rows:** `winlog.event_data.TargetUserName.keyword`, `source.ip`
   - **Metrics:** Count
   - **Add filter in visualization:** Count > 5

Or use **Alerting** feature to create a threshold alert.

---

### PowerShell Script Execution

**Splunk:**
```spl
index=windows EventCode=4104
| search ScriptBlockText=*malicious*
```

**Kibana:**
```kql
event.code: 4104 and powershell.file.script_block_text: *malicious*
```

---

### New Service Installed

**Splunk:**
```spl
EventCode=7045
| table ServiceName, ImagePath
```

**Kibana:**
```kql
event.code: 7045
```

View in **Discover** and add columns:
- `winlog.event_data.ServiceName`
- `winlog.event_data.ImagePath`

---

## 9. Kibana-Specific Features

### Lucene Syntax (Alternative to KQL)

Kibana also supports **Lucene Query Syntax**. Toggle it in the search bar.

**Lucene examples:**
```lucene
status:404 AND user:admin
status:[400 TO 499]
message:/error.*/
_exists_:user
NOT _exists_:status
```

Lucene is more powerful but less user-friendly than KQL.

---

### Filters (GUI-Based)

Instead of typing queries, you can use Kibana's **Filter** builder:
1. Click **+ Add filter**
2. Select field, operator, value
3. Combine multiple filters

This is easier for beginners and non-technical users.

---

## 10. Advanced: Elasticsearch Query DSL

For complex queries beyond KQL, use **Dev Tools → Console** with Elasticsearch Query DSL:

### Example: Aggregation with Filtering

```json
GET winlogbeat-*/_search
{
  "query": {
    "bool": {
      "must": [
        { "match": { "event.code": "4625" } }
      ],
      "filter": [
        { "range": { "@timestamp": { "gte": "now-1h" } } }
      ]
    }
  },
  "aggs": {
    "top_users": {
      "terms": {
        "field": "winlog.event_data.TargetUserName.keyword",
        "size": 10
      }
    }
  },
  "size": 0
}
```

This counts failed logins in the last hour, grouped by username.

---

## 11. Practical Examples: Translating Splunk to Kibana

### Example 1: Failed SSH Logins

**Splunk:**
```spl
index=linux sourcetype=auth failed password
| stats count by src_ip
| where count>10
```

**Kibana (KQL):**
```kql
message: "failed password"
```

Then create a visualization:
- **Type:** Data table
- **Rows:** `source.ip`
- **Metrics:** Count
- **Filter:** Count > 10

---

### Example 2: HTTP 404 Errors Over Time

**Splunk:**
```spl
index=web status=404
| timechart span=1h count
```

**Kibana (KQL):**
```kql
status: 404
```

Then create a visualization:
- **Type:** Line chart
- **Horizontal axis:** `@timestamp` (per hour)
- **Vertical axis:** Count

---

### Example 3: Top 10 Users with Failed Logins

**Splunk:**
```spl
EventCode=4625
| top 10 TargetUserName
```

**Kibana (KQL):**
```kql
event.code: 4625
```

Then create a visualization:
- **Type:** Bar chart or Table
- **Rows:** `winlog.event_data.TargetUserName.keyword`
- **Metrics:** Count
- **Limit:** 10

---

## 12. Key Differences Summary

| Feature | Splunk | Kibana |
|---------|--------|--------|
| **Query language** | SPL | KQL or Lucene |
| **Field separator** | `=` | `:` |
| **Pipes** | `\| stats`, `\| timechart` | Not in KQL; use Visualizations |
| **Aggregations** | In query with pipes | Separate Visualization layer |
| **Time filters** | `earliest`, `latest` | Time Picker or `@timestamp` |
| **Regex** | `\| regex` | Lucene syntax or filters |
| **Field existence** | `field=*` | `field: *` |

---

## 13. Cheat Sheet: Common Translations

| Task | Splunk (SPL) | Kibana (KQL) |
|------|--------------|--------------|
| Simple search | `error` | `error` |
| Field equals | `status=404` | `status: 404` |
| Multiple conditions | `status=404 user=admin` | `status: 404 and user: admin` |
| OR | `status=404 OR status=500` | `status: (404 or 500)` |
| NOT | `NOT status=200` | `not status: 200` |
| Wildcard | `user=admin*` | `user: admin*` |
| Field exists | `status=*` | `status: *` |
| Greater than | `status>=400` | `status >= 400` |
| Time range | `earliest=-1h` | Time Picker or `@timestamp > "now-1h"` |
| Count by field | `\| stats count by user` | Visualization: Count by user |
| Top 10 | `\| top 10 user` | Visualization: Top 10 user |
| Time series | `\| timechart count` | Visualization: Line chart by @timestamp |

---

## 14. Tips for Kibana Users Coming from Splunk

1. **Think in two layers:**
   - KQL for filtering (like SPL's search part)
   - Visualizations for aggregations (like SPL's pipes)

2. **Use Discover for exploration:**
   - Like Splunk's search interface
   - View raw events, filter, inspect fields

3. **Use Lens for quick visualizations:**
   - Drag-and-drop interface
   - Easier than traditional Visualizations

4. **Learn Elasticsearch Query DSL:**
   - For complex queries beyond KQL
   - Access via Dev Tools → Console

5. **Use saved searches and dashboards:**
   - Like Splunk's saved searches and dashboards
   - Can share with team

6. **Set up alerts:**
   - Kibana Alerting (Stack → Alerts and Insights → Rules)
   - Similar to Splunk alerts

---

## 15. Resources

- **KQL Syntax Reference:** https://www.elastic.co/guide/en/kibana/current/kuery-query.html
- **Lucene Query Syntax:** https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl-query-string-query.html
- **Elasticsearch Query DSL:** https://www.elastic.co/guide/en/elasticsearch/reference/current/query-dsl.html
- **Kibana Lens:** https://www.elastic.co/guide/en/kibana/current/lens.html

---

## Conclusion

While SPL and KQL have different syntax, they accomplish the same goals. The main difference:

- **Splunk:** Query and aggregation in one language (SPL with pipes)
- **Kibana:** Filtering with KQL, aggregation with Visualizations UI

Once you get used to Kibana's approach, it's just as powerful as Splunk. And when you need more power, you can always drop down to Elasticsearch Query DSL.

**For your CV:** You can now legitimately say you understand both Splunk SPL and Elastic KQL query languages for log analysis and security monitoring.
