import type {
  EquipmentTypeVersion,
  PhysicalEquipment,
  PhysicalInstallation,
  PhysicalLocation,
  PhysicalPort,
  PhysicalSite,
} from '@fibermap/contracts';
import type { FormEvent, JSX } from 'react';
import { useCallback, useEffect, useState } from 'react';
import { rateLimitMessage } from './api-error.js';

interface Props {
  tenantId: string;
  roleKeys: string[];
  csrf: string;
}

interface Page<T> {
  items: T[];
  nextCursor?: string;
}

async function api<T>(path: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json');
  if (init.body) headers.set('Content-Type', 'application/json');
  const response = await fetch(path, { ...init, headers, credentials: 'same-origin' });
  if (!response.ok) {
    const rateLimitError = rateLimitMessage(response);
    if (rateLimitError) throw new Error(rateLimitError);
    const body = (await response.json().catch(() => ({}))) as { message?: string };
    throw new Error(body.message ?? `Request failed (${response.status}).`);
  }
  return {
    data: (response.status === 204 ? undefined : await response.json()) as T,
    etag: response.headers.get('ETag') ?? undefined,
  };
}

export function EquipmentPanel({ tenantId, roleKeys, csrf }: Props): JSX.Element {
  const [types, setTypes] = useState<EquipmentTypeVersion[]>([]);
  const [equipment, setEquipment] = useState<PhysicalEquipment[]>([]);
  const [sites, setSites] = useState<PhysicalSite[]>([]);
  const [locations, setLocations] = useState<PhysicalLocation[]>([]);
  const [selectedEquipmentId, setSelectedEquipmentId] = useState('');
  const [selectedSiteId, setSelectedSiteId] = useState('');
  const [ports, setPorts] = useState<PhysicalPort[]>([]);
  const [installations, setInstallations] = useState<PhysicalInstallation[]>([]);
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const canEdit = roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin', 'tenant_editor'].includes(role),
  );
  const canManageLifecycle = roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin'].includes(role),
  );
  const selectedEquipment = equipment.find((item) => item.equipmentId === selectedEquipmentId);

  const refresh = useCallback(async () => {
    setError('');
    try {
      const [typeResult, equipmentResult, siteResult] = await Promise.all([
        api<{ items: EquipmentTypeVersion[] }>(`/api/v1/tenants/${tenantId}/equipment-types`),
        api<Page<PhysicalEquipment>>(`/api/v1/tenants/${tenantId}/equipment?limit=100`),
        api<Page<PhysicalSite>>(`/api/v1/tenants/${tenantId}/sites?limit=100`),
      ]);
      setTypes(typeResult.data.items);
      setEquipment(equipmentResult.data.items);
      setSites(siteResult.data.items);
      const nextEquipmentId = equipmentResult.data.items.some(
        (item) => item.equipmentId === selectedEquipmentId,
      )
        ? selectedEquipmentId
        : (equipmentResult.data.items[0]?.equipmentId ?? '');
      const nextSiteId = siteResult.data.items.some((item) => item.siteId === selectedSiteId)
        ? selectedSiteId
        : (siteResult.data.items[0]?.siteId ?? '');
      setSelectedEquipmentId(nextEquipmentId);
      setSelectedSiteId(nextSiteId);
      if (nextSiteId) {
        const locationsResult = await api<{ items: PhysicalLocation[] }>(
          `/api/v1/tenants/${tenantId}/sites/${nextSiteId}/locations`,
        );
        setLocations(locationsResult.data.items);
      } else {
        setLocations([]);
      }
      if (nextEquipmentId) {
        const [portResult, installationResult] = await Promise.all([
          api<{ items: PhysicalPort[] }>(
            `/api/v1/tenants/${tenantId}/equipment/${nextEquipmentId}/ports`,
          ),
          api<{ items: PhysicalInstallation[] }>(
            `/api/v1/tenants/${tenantId}/equipment/${nextEquipmentId}/installations`,
          ),
        ]);
        setPorts(portResult.data.items);
        setInstallations(installationResult.data.items);
      } else {
        setPorts([]);
        setInstallations([]);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment inventory could not be loaded.');
    }
  }, [tenantId, selectedEquipmentId, selectedSiteId]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function createEquipment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    let specifications: unknown = {};
    const rawSpecifications = String(data.get('specifications') ?? '').trim();
    if (rawSpecifications) {
      try {
        specifications = JSON.parse(rawSpecifications) as unknown;
      } catch {
        setError('Specifications must be a valid JSON object.');
        return;
      }
    }
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const created = await api<PhysicalEquipment>(`/api/v1/tenants/${tenantId}/equipment`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          typeKey: data.get('typeKey'),
          displayName: data.get('displayName') || undefined,
          manufacturer: data.get('manufacturer') || undefined,
          model: data.get('model') || undefined,
          serialNumber: data.get('serialNumber') || undefined,
          assetTag: data.get('assetTag') || undefined,
          parentEquipmentId: data.get('parentEquipmentId') || undefined,
          specifications,
        }),
      });
      setSelectedEquipmentId(created.data.equipmentId);
      setNotice('Equipment registered and audited.');
      form.reset();
      await refresh();
      setSelectedEquipmentId(created.data.equipmentId);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment could not be registered.');
    } finally {
      setBusy(false);
    }
  }

  async function updateEquipmentName(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEquipment) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/equipment/${selectedEquipment.equipmentId}`, {
        method: 'PATCH',
        headers: { 'X-CSRF-Token': csrf, 'If-Match': `"${selectedEquipment.rowVersion}"` },
        body: JSON.stringify({
          displayName: String(data.get('displayName') ?? ''),
          manufacturer: selectedEquipment.manufacturer,
          model: selectedEquipment.model,
          serialNumber: selectedEquipment.serialNumber,
          assetTag: selectedEquipment.assetTag,
          parentEquipmentId: selectedEquipment.parentEquipmentId,
          specifications: selectedEquipment.specifications,
        }),
      });
      setNotice('Equipment updated and audited.');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  async function installationCommand(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEquipment) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(
        `/api/v1/tenants/${tenantId}/equipment/${selectedEquipment.equipmentId}/installations`,
        {
          method: 'POST',
          headers: {
            'X-CSRF-Token': csrf,
            'If-Match': `"${selectedEquipment.rowVersion}"`,
            'Idempotency-Key': crypto.randomUUID(),
          },
          body: JSON.stringify({
            locationId: data.get('locationId'),
            installedAt: data.get('installedAt') || undefined,
            reason: data.get('reason') || undefined,
          }),
        },
      );
      setNotice('Equipment installation recorded and audited.');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment could not be installed.');
    } finally {
      setBusy(false);
    }
  }

  async function removeEquipment() {
    if (!selectedEquipment) return;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/equipment/${selectedEquipment.equipmentId}/removal`, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${selectedEquipment.rowVersion}"`,
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify({}),
      });
      setNotice('Equipment removed from installation and audited.');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment could not be removed.');
    } finally {
      setBusy(false);
    }
  }

  async function equipmentLifecycle(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEquipment) return;
    const data = new FormData(event.currentTarget);
    const lifecycle = String(data.get('lifecycle') ?? '');
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(
        `/api/v1/tenants/${tenantId}/equipment/${selectedEquipment.equipmentId}/lifecycle`,
        {
          method: 'POST',
          headers: {
            'X-CSRF-Token': csrf,
            'If-Match': `"${selectedEquipment.rowVersion}"`,
            'Idempotency-Key': crypto.randomUUID(),
          },
          body: JSON.stringify({ status: lifecycle }),
        },
      );
      setNotice(`Equipment lifecycle changed to ${lifecycle.toLowerCase()}.`);
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment lifecycle change failed.');
    } finally {
      setBusy(false);
    }
  }

  async function replaceEquipment(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selectedEquipment) return;
    const data = new FormData(event.currentTarget);
    const copyPorts = data.get('copyPorts') === 'on';
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await api<PhysicalEquipment>(
        `/api/v1/tenants/${tenantId}/equipment/${selectedEquipment.equipmentId}/replacement`,
        {
          method: 'POST',
          headers: {
            'X-CSRF-Token': csrf,
            'If-Match': `"${selectedEquipment.rowVersion}"`,
            'Idempotency-Key': crypto.randomUUID(),
          },
          body: JSON.stringify({
            typeKey: data.get('typeKey'),
            displayName: data.get('displayName') || undefined,
            copyPorts,
            reason: data.get('reason') || undefined,
          }),
        },
      );
      setSelectedEquipmentId(result.data.equipmentId);
      setNotice('Equipment replaced with a new identity; history retained.');
      await refresh();
      setSelectedEquipmentId(result.data.equipmentId);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Equipment replacement failed.');
    } finally {
      setBusy(false);
    }
  }

  async function createPort(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    if (!selectedEquipment) return;
    const data = new FormData(event.currentTarget);
    const body = portBody(data);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/equipment/${selectedEquipment.equipmentId}/ports`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify(body),
      });
      setNotice('Physical port created and audited.');
      form.reset();
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Physical port could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function updatePortLabel(event: FormEvent<HTMLFormElement>, port: PhysicalPort) {
    event.preventDefault();
    if (!selectedEquipment) return;
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/ports/${port.portId}`, {
        method: 'PATCH',
        headers: { 'X-CSRF-Token': csrf, 'If-Match': `"${port.rowVersion}"` },
        body: JSON.stringify({
          portKey: port.portKey,
          label: data.get('label') || undefined,
          portType: port.portType,
          connector: port.connector,
          direction: port.direction,
          fiberMode: port.fiberMode,
          wavelengthNm: port.wavelengthNm,
          reachM: port.reachM,
          opticalProvenance: port.opticalProvenance,
        }),
      });
      setNotice('Port updated and audited.');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Port could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  async function portLifecycle(port: PhysicalPort, lifecycle: string) {
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/ports/${port.portId}/lifecycle`, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${port.rowVersion}"`,
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify({ status: lifecycle }),
      });
      setNotice(`Port lifecycle changed to ${lifecycle.toLowerCase()}.`);
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Port lifecycle change failed.');
    } finally {
      setBusy(false);
    }
  }

  async function replacePort(event: FormEvent<HTMLFormElement>, port: PhysicalPort) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/ports/${port.portId}/replacement`, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${port.rowVersion}"`,
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify({
          portKey: data.get('portKey'),
          label: data.get('label') || undefined,
          portType: port.portType,
          connector: port.connector,
          direction: port.direction,
          fiberMode: port.fiberMode,
          wavelengthNm: port.wavelengthNm,
          reachM: port.reachM,
          opticalProvenance: port.opticalProvenance,
        }),
      });
      setNotice('Port replaced with a new identity; history retained.');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Port replacement failed.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card" aria-labelledby="equipment-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">D04 physical equipment</p>
          <h2 id="equipment-heading">Equipment and ports</h2>
        </div>
        <button className="button secondary" type="button" onClick={() => void refresh()}>
          Refresh equipment
        </button>
      </div>
      {canEdit && (
        <form className="stack" onSubmit={(event) => void createEquipment(event)}>
          <h3>Register equipment</h3>
          <label className="field">
            <span>Equipment type</span>
            <select name="typeKey" required>
              {types
                .filter((item) => item.assignable)
                .map((item) => (
                  <option key={`${item.typeKey}:${item.typeVersion}`} value={item.typeKey}>
                    {item.displayName} ({item.typeKey})
                  </option>
                ))}
            </select>
          </label>
          <label className="field">
            <span>Display name</span>
            <input name="displayName" maxLength={200} />
          </label>
          <div className="grid">
            <label className="field">
              <span>Manufacturer</span>
              <input name="manufacturer" maxLength={120} />
            </label>
            <label className="field">
              <span>Model</span>
              <input name="model" maxLength={120} />
            </label>
          </div>
          <div className="grid">
            <label className="field">
              <span>Serial number</span>
              <input name="serialNumber" maxLength={200} />
            </label>
            <label className="field">
              <span>Asset tag</span>
              <input name="assetTag" maxLength={120} />
            </label>
          </div>
          <label className="field">
            <span>Parent equipment</span>
            <select name="parentEquipmentId">
              <option value="">No parent</option>
              {equipment
                .filter((item) => !['RETIRED', 'REPLACED'].includes(item.lifecycle))
                .map((item) => (
                  <option key={item.equipmentId} value={item.equipmentId}>
                    {item.displayName ?? item.equipmentTypeKey}
                  </option>
                ))}
            </select>
          </label>
          <label className="field">
            <span>Specifications (JSON object)</span>
            <textarea
              name="specifications"
              rows={3}
              placeholder='{"rackUnits":2,"notes":"Optional notes"}'
            />
          </label>
          <button className="button" type="submit" disabled={busy || types.length === 0}>
            Register equipment
          </button>
        </form>
      )}

      <div className="grid">
        <label className="field">
          <span>Equipment record</span>
          <select
            value={selectedEquipmentId}
            onChange={(event) => setSelectedEquipmentId(event.target.value)}
          >
            <option value="">Select equipment</option>
            {equipment.map((item) => (
              <option key={item.equipmentId} value={item.equipmentId}>
                {item.displayName ?? item.equipmentTypeKey} · {item.lifecycle.toLowerCase()}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          <span>Installation site</span>
          <select
            value={selectedSiteId}
            onChange={(event) => setSelectedSiteId(event.target.value)}
          >
            <option value="">Select site</option>
            {sites.map((site) => (
              <option key={site.siteId} value={site.siteId}>
                {site.name}
              </option>
            ))}
          </select>
        </label>
      </div>

      {selectedEquipment && (
        <>
          <article className="equipment-summary">
            <div>
              <h3>{selectedEquipment.displayName ?? selectedEquipment.equipmentTypeKey}</h3>
              <p className="muted">
                {selectedEquipment.equipmentTypeKey} v{selectedEquipment.equipmentTypeVersion} ·{' '}
                {selectedEquipment.lifecycle.toLowerCase()} · version {selectedEquipment.rowVersion}
              </p>
              {selectedEquipment.currentInstallation && (
                <p>
                  Installed at{' '}
                  {locations.find(
                    (item) => item.locationId === selectedEquipment.currentInstallation?.locationId,
                  )?.name ?? selectedEquipment.currentInstallation.locationId}
                </p>
              )}
              {selectedEquipment.assetTag && (
                <p className="muted">Asset tag {selectedEquipment.assetTag}</p>
              )}
            </div>
          </article>
          {canEdit && (
            <form className="stack" onSubmit={(event) => void updateEquipmentName(event)}>
              <label className="field">
                <span>Equipment display name</span>
                <input
                  name="displayName"
                  maxLength={200}
                  defaultValue={selectedEquipment.displayName ?? ''}
                />
              </label>
              <button className="button secondary" type="submit" disabled={busy}>
                Save equipment details
              </button>
            </form>
          )}
          {canEdit && (
            <form className="grid" onSubmit={(event) => void installationCommand(event)}>
              <label className="field">
                <span>Install or move to location</span>
                <select name="locationId" required>
                  <option value="">Select location</option>
                  {locations
                    .filter((item) => item.status === 'ACTIVE')
                    .map((item) => (
                      <option key={item.locationId} value={item.locationId}>
                        {item.name} ({item.locationCode})
                      </option>
                    ))}
                </select>
              </label>
              <label className="field">
                <span>Installed at (optional)</span>
                <input name="installedAt" type="datetime-local" />
              </label>
              <label className="field">
                <span>Installation reason</span>
                <input name="reason" maxLength={1000} />
              </label>
              <button className="button" type="submit" disabled={busy || locations.length === 0}>
                Record installation / move
              </button>
            </form>
          )}
          {canEdit && selectedEquipment.currentInstallation && (
            <button
              className="button secondary"
              type="button"
              disabled={busy}
              onClick={() => void removeEquipment()}
            >
              Remove equipment to storage
            </button>
          )}
          {canManageLifecycle && (
            <div className="grid">
              <form className="stack" onSubmit={(event) => void equipmentLifecycle(event)}>
                <label className="field">
                  <span>Equipment lifecycle action</span>
                  <select name="lifecycle">
                    {selectedEquipment.lifecycle === 'INSTALLED' && (
                      <option value="RESTRICTED">Restrict installed equipment</option>
                    )}
                    {selectedEquipment.lifecycle === 'RESTRICTED' && (
                      <option value="INSTALLED">Restore installed equipment</option>
                    )}
                    {['PROPOSED', 'STORED', 'RESTRICTED'].includes(selectedEquipment.lifecycle) && (
                      <option value="RETIRED">Retire equipment</option>
                    )}
                  </select>
                </label>
                <button className="button secondary" type="submit" disabled={busy}>
                  Apply lifecycle
                </button>
              </form>
              {!['RETIRED', 'REPLACED'].includes(selectedEquipment.lifecycle) && (
                <form className="stack" onSubmit={(event) => void replaceEquipment(event)}>
                  <label className="field">
                    <span>Successor equipment type</span>
                    <select name="typeKey" required>
                      {types
                        .filter((item) => item.assignable)
                        .map((item) => (
                          <option key={`${item.typeKey}:${item.typeVersion}`} value={item.typeKey}>
                            {item.displayName} ({item.typeKey})
                          </option>
                        ))}
                    </select>
                  </label>
                  <label className="field">
                    <span>Successor display name</span>
                    <input name="displayName" maxLength={200} />
                  </label>
                  <label>
                    <input name="copyPorts" type="checkbox" /> Copy port definitions using new port
                    identities
                  </label>
                  <label className="field">
                    <span>Replacement reason</span>
                    <input name="reason" maxLength={1000} />
                  </label>
                  <button className="button secondary" type="submit" disabled={busy}>
                    Replace equipment
                  </button>
                </form>
              )}
            </div>
          )}

          <h3>Ports</h3>
          {canEdit && (
            <form className="stack" onSubmit={(event) => void createPort(event)}>
              <div className="grid">
                <label className="field">
                  <span>Port key</span>
                  <input name="portKey" required maxLength={120} />
                </label>
                <label className="field">
                  <span>Port label</span>
                  <input name="label" maxLength={200} />
                </label>
              </div>
              <div className="grid">
                <label className="field">
                  <span>Physical type</span>
                  <select name="portType">
                    <option>OPTICAL</option>
                    <option>ELECTRICAL</option>
                    <option>OTHER</option>
                  </select>
                </label>
                <label className="field">
                  <span>Connector</span>
                  <input name="connector" defaultValue="UNKNOWN" maxLength={80} />
                </label>
              </div>
              <div className="grid">
                <label className="field">
                  <span>Direction</span>
                  <select name="direction">
                    <option>UNKNOWN</option>
                    <option>IN</option>
                    <option>OUT</option>
                    <option>BIDIRECTIONAL</option>
                  </select>
                </label>
                <label className="field">
                  <span>Fiber mode</span>
                  <select name="fiberMode">
                    <option>UNKNOWN</option>
                    <option>SINGLE_MODE</option>
                    <option>MULTI_MODE</option>
                  </select>
                </label>
              </div>
              <div className="grid">
                <label className="field">
                  <span>Wavelength (nm)</span>
                  <input name="wavelengthNm" type="number" min="1" step="1" />
                </label>
                <label className="field">
                  <span>Reach (m)</span>
                  <input name="reachM" type="number" min="1" step="1" />
                </label>
              </div>
              <label className="field">
                <span>Optical provenance</span>
                <input name="opticalProvenance" maxLength={500} />
              </label>
              <button className="button" type="submit" disabled={busy}>
                Create port
              </button>
            </form>
          )}
          {ports.length === 0 ? (
            <p className="muted">No ports on this equipment.</p>
          ) : (
            <ul className="workspace-list">
              {ports.map((port) => (
                <li key={port.portId}>
                  <div>
                    <strong>{port.label ?? port.portKey}</strong>
                    <p className="muted">
                      {port.portType} · {port.connector} · {port.direction} ·{' '}
                      {port.lifecycle.toLowerCase()} · v{port.rowVersion}
                    </p>
                    <p className="muted">
                      Fiber mode {port.fiberMode}; wavelength {port.wavelengthNm ?? 'unknown'} nm;
                      reach {port.reachM ?? 'unknown'} m
                    </p>
                  </div>
                  {canEdit && (
                    <form className="stack" onSubmit={(event) => void updatePortLabel(event, port)}>
                      <label className="field">
                        <span>Port label</span>
                        <input name="label" maxLength={200} defaultValue={port.label ?? ''} />
                      </label>
                      <button className="button secondary" type="submit" disabled={busy}>
                        Save port label
                      </button>
                    </form>
                  )}
                  {canManageLifecycle && !['RETIRED', 'REPLACED'].includes(port.lifecycle) && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void portLifecycle(
                          port,
                          port.lifecycle === 'PROPOSED'
                            ? 'ACTIVE'
                            : port.lifecycle === 'ACTIVE'
                              ? 'RESTRICTED'
                              : 'ACTIVE',
                        )
                      }
                    >
                      Change port lifecycle
                    </button>
                  )}
                  {canManageLifecycle && !['RETIRED', 'REPLACED'].includes(port.lifecycle) && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() => void portLifecycle(port, 'RETIRED')}
                    >
                      Retire port
                    </button>
                  )}
                  {canManageLifecycle && !['RETIRED', 'REPLACED'].includes(port.lifecycle) && (
                    <form className="stack" onSubmit={(event) => void replacePort(event, port)}>
                      <label className="field">
                        <span>Replacement port key</span>
                        <input
                          name="portKey"
                          required
                          maxLength={120}
                          defaultValue={`${port.portKey}-replacement`}
                        />
                      </label>
                      <label className="field">
                        <span>Replacement label</span>
                        <input name="label" maxLength={200} defaultValue={port.label ?? ''} />
                      </label>
                      <button className="button secondary" type="submit" disabled={busy}>
                        Replace port
                      </button>
                    </form>
                  )}
                </li>
              ))}
            </ul>
          )}

          <h3>Installation history</h3>
          {installations.length === 0 ? (
            <p className="muted">No installation history.</p>
          ) : (
            <ol className="audit-list">
              {installations.map((item) => (
                <li key={item.installationId}>
                  <strong>
                    {locations.find((location) => location.locationId === item.locationId)?.name ??
                      item.locationId}
                  </strong>
                  <p className="muted">
                    {new Date(item.installedAt).toLocaleString()} –{' '}
                    {item.removedAt ? new Date(item.removedAt).toLocaleString() : 'current'}
                  </p>
                  {item.reason && <p>{item.reason}</p>}
                </li>
              ))}
            </ol>
          )}
        </>
      )}
      {notice && (
        <p className="notice success" role="status">
          {notice}
        </p>
      )}
      {error && (
        <p className="notice error" role="alert">
          {error}
        </p>
      )}
      <p className="muted">
        Equipment and port IDs are stable; replacements create new IDs and preserve the predecessor
        relation.
      </p>
    </section>
  );
}

function portBody(data: FormData): Record<string, unknown> {
  return {
    portKey: data.get('portKey'),
    label: data.get('label') || undefined,
    portType: data.get('portType'),
    connector: data.get('connector') || undefined,
    direction: data.get('direction'),
    fiberMode: data.get('fiberMode'),
    wavelengthNm: data.get('wavelengthNm') || undefined,
    reachM: data.get('reachM') || undefined,
    opticalProvenance: data.get('opticalProvenance') || undefined,
  };
}
