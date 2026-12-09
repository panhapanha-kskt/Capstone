# Week 9 Alerts "Assigned To" toggle audit and fix

**DNS Traffic Anomaly Detection · reviewed 2026-12-09**

The "Assigned To: Me / All" toggle on the Alerts page (`http://127.0.0.1:9000/alerts`) works. "Me" shows nothing because none of the 150 alerts in the current feed is assigned to anyone. The audit also found two defects in [`dashboard/alerts.html`](../../dashboard/alerts.html), and both are now fixed.

## Reported problem

On the Alerts page, the "Open alerts by severity" and "Alerts by type" charts each have an **Assigned To: Me / All** toggle. When "Me" was selected, the charts did not seem to show the current analyst's alerts.

## Root cause

The toggle filter is correct. It keeps only the alerts whose saved assignee matches the current actor ([`alerts.html:369`](../../dashboard/alerts.html#L369)):

```js
return scope === "me" ? alerts.filter(a => a.assigned_id === currentActor()) : alerts;
```

- The current actor resolves to `analyst-1`, which the header shows as "SOC Analyst 1 · Tier 1".
- `assigned_id` comes only from an alert's saved workflow record (`f.management.assigned_to`). An alert with no saved record has `assigned_id = null`.
- None of the 150 alerts in the feed has a saved record. Every row shows "—" in the **Assigned To** column.
- Without a saved record, the page fills in a status itself ([`alerts.html:330`](../../dashboard/alerts.html#L330)). High and Critical alerts are shown as "Investigating" without anyone having set that status. The Assigned Date column shows the alert's own timestamp for the same reason.
- `dashboard/data/alert_management.json` holds 296 saved records. 170 are assigned to `analyst-1`: 162 Acknowledged, 7 Escalated and 1 Investigating. They belong to older alerts that are no longer in the 150-record feed.

So "Me" correctly finds zero alerts. The severity chart shows 0 ("No open alerts assigned to you") and the type chart is empty, which looks as if the button did nothing.

## Defects found and fixed

| ID | Severity | Finding | Consequence | Status |
|---|---|---|---|---|
| W9-1 | Medium | The "Alerts by type" chart ([`TypeBars`](../../dashboard/alerts.html#L416)) counted only `Open` and `Investigating` alerts. The "Open alerts by severity" chart counts every open status (`Open`, `Acknowledged`, `Investigating`, `Escalated`) and leaves out suppressed alerts. | The two charts disagreed. Under "Me", the type chart would have left out 169 of the 170 alerts saved for `analyst-1` (162 Acknowledged and 7 Escalated). It also counted suppressed alerts. | Fixed 2026-12-09. |
| W9-2 | Low | The rules `.assigned a` and `.assigned a.on` in the page's inline CSS styled `<a>` elements, but the toggle uses `<button>` elements. | Dead code. The real styling comes from [`soc-workbench.css:66-69`](../../dashboard/static/css/soc-workbench.css). | Removed 2026-12-09. |

## Changes made

The type chart now counts the same set of alerts as the severity chart: every open alert that is not suppressed. The two bars now mean:

- **Open (blue):** the status is still `Open`, so nobody has picked the alert up yet.
- **In progress (orange):** the status is `Acknowledged`, `Investigating` or `Escalated`. This legend entry was renamed from "Investigating", since it now covers three statuses. The chart's screen-reader label changed to "Open and in-progress alerts by detection type".

```diff
     for (const a of scoped(alerts, scope)){
+      if (!a.is_open || a.suppressed) continue;
       const t = types[a.type] ??= {open:0, inv:0};
       if (a.status === "Open") t.open++;
-      else if (a.status === "Investigating") t.inv++;
+      else t.inv++;
     }
```

The two dead CSS rules were deleted from the page's inline styles:

```diff
-  .assigned a{color:var(--cyan);text-decoration:none;cursor:pointer}
-  .assigned a.on{color:var(--green);font-weight:600}
```

## Verification

- The page's main inline script passed `node --check` after the edit.
- **Not verified in a browser.** The automation browser was not logged in to the Go gateway, so `/alerts` redirected to the login page.
- No restart is needed. The Python server reads `alerts.html` from disk, so a hard refresh (Ctrl+Shift+R) loads the change.

To check by hand:

1. Open any alert in the table and set **Assign** to SOC Analyst 1.
2. Click **Me** on both charts. Each should show 1 alert.
3. Acknowledge that alert. It should stay in both charts, now in the orange "In progress" bar of the type chart.

## Open question

The feed shows High alerts as "Investigating" even when nobody has touched them, because the status is derived rather than saved. Analysts may read this as someone already working the alert. Showing such alerts as "Open" (or marking them "derived") would make the table and the "Me" filter easier to read. This document does not change that behaviour.
