import { useEffect, useState } from "react";

const ZONE_REFRESH_MS = 5_000; // near real time: Technitium changes show up within 5 s

/**
 * "Your simulated domain": the workspace's domain as hosted on the SOC's Technitium DNS
 * server, with its records. Records are added from the Input Domain form above; here they
 * can be reviewed and removed. Refreshes on an interval because the SOC also hosts a saved
 * domain by itself.
 */
export default function DnsZoneManager({ orgId, isAdmin, allowed, request, refreshKey, onNotice, onRecordTypes }) {
  const [zoneState, setZoneState] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState("");
  const [error, setError] = useState("");

  useEffect(() => {
    if (!orgId) return undefined;
    const controller = new AbortController();
    let active = true;

    async function loadZone() {
      try {
        const data = await request(`/api/dns-zone?${new URLSearchParams({ org_id: orgId })}`, {
          signal: controller.signal,
        });
        if (!active) return;
        setZoneState(data);
        setError(data.error || "");
        if (data.record_types) onRecordTypes?.(data.record_types);
      } catch (loadError) {
        if (active && loadError.name !== "AbortError") setError(loadError.message);
      } finally {
        if (active) setLoading(false);
      }
    }

    loadZone();
    const timer = window.setInterval(loadZone, ZONE_REFRESH_MS);
    return () => {
      active = false;
      controller.abort();
      window.clearInterval(timer);
    };
  }, [orgId, request, refreshKey, onRecordTypes]);

  async function post(path, body, action) {
    setBusy(action);
    setError("");
    try {
      const data = await request(path, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-SOC-Request": "1" },
        body: JSON.stringify({ org_id: orgId, ...body }),
      });
      setZoneState((previous) => ({ ...previous, ...data }));
      if (data.error) setError(data.error);
      return data;
    } catch (postError) {
      setError(postError.message);
      return null;
    } finally {
      setBusy("");
    }
  }

  async function handleDeleteRecord(item) {
    if (!window.confirm(`Delete the ${item.type} record ${item.name} (${item.value})?`)) return;
    const data = await post(
      "/api/dns-zone/record",
      { action: "delete", type: item.type, name: item.name, rdata: item.rdata },
      `delete-${item.name}-${item.type}-${item.value}`,
    );
    if (data?.deleted) onNotice(`${item.type} record removed from ${item.name}.`);
  }

  async function handleDeleteZone() {
    const name = zoneState?.zone?.name;
    if (!name || !window.confirm(`Remove ${name} and all its records from Technitium?`)) return;
    const data = await post("/api/dns-zone/delete", {}, "delete-zone");
    if (data && !data.zone) onNotice(`${name} was removed from Technitium.`);
  }

  const zone = zoneState?.zone;
  const canEdit = allowed && isAdmin && !busy;

  return (
    <div className="saas-panel saas-dns-zone">
      <div className="saas-panel-header">
        <div>
          <h3>Your simulated domain</h3>
          <p>
            {zone
              ? `${zone.name} on the SOC's Technitium DNS server · set up like ${zone.template || "the default template"} · monitored by the SOC`
              : "Not created yet. Enter your domain, a record type and a value above, then click Simulate."}
          </p>
        </div>
        <div className="saas-dns-zone-actions">
          <span className="saas-data-tag">{zone ? `${zoneState.records.length} RECORDS` : "NOT HOSTED"}</span>
          {zone && isAdmin && (
            <button type="button" className="saas-button danger-outline" onClick={handleDeleteZone} disabled={!canEdit}>
              {busy === "delete-zone" ? "Removing..." : "Remove domain"}
            </button>
          )}
        </div>
      </div>

      {error && <div className="saas-error" role="alert">{error}</div>}

      {loading && !zoneState ? (
        <p className="saas-dns-test-empty">Loading your domain...</p>
      ) : zone && (
        <div className="saas-dns-test-table-wrap">
          <table className="saas-dns-test-table saas-dns-zone-table">
            <thead><tr><th>Name</th><th>Type</th><th>TTL</th><th>Value</th><th aria-label="Actions" /></tr></thead>
            <tbody>
              {zoneState.records.map((item) => {
                const key = `${item.name}-${item.type}-${item.value}`;
                return (
                  <tr key={key}>
                    <td>{item.name}</td>
                    <td>{item.type}</td>
                    <td>{item.ttl}</td>
                    <td><code>{item.value}</code></td>
                    <td>
                      {isAdmin && item.editable && (
                        <button
                          type="button"
                          className="saas-text-button danger"
                          onClick={() => handleDeleteRecord(item)}
                          disabled={!canEdit}
                        >
                          {busy === `delete-${key}` ? "Deleting..." : "Delete"}
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
