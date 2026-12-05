import type {
  GeoJsonGeometry,
  GeospatialPlace,
  PhysicalLocation,
  PhysicalSite,
  PhysicalSupportAsset,
} from '@fibermap/contracts';
import type { FormEvent, JSX } from 'react';
import { useCallback, useEffect, useMemo, useState } from 'react';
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
type EditableInventory = GeospatialPlace | PhysicalSite | PhysicalLocation | PhysicalSupportAsset;
type InventoryKind = 'places' | 'sites' | 'locations' | 'support-assets';

async function api<T>(path: string, init: RequestInit = {}): Promise<{ data: T; etag?: string }> {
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
  return { data: (await response.json()) as T, etag: response.headers.get('ETag') ?? undefined };
}

export function InventoryPanel({ tenantId, roleKeys, csrf }: Props): JSX.Element {
  const [places, setPlaces] = useState<GeospatialPlace[]>([]);
  const [sites, setSites] = useState<PhysicalSite[]>([]);
  const [locations, setLocations] = useState<PhysicalLocation[]>([]);
  const [assets, setAssets] = useState<PhysicalSupportAsset[]>([]);
  const [editing, setEditing] = useState<{
    kind: InventoryKind;
    resource: EditableInventory;
  } | null>(null);
  const [editName, setEditName] = useState('');
  const [selectedSite, setSelectedSite] = useState('');
  const [movingLocation, setMovingLocation] = useState('');
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const canEdit = roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin', 'tenant_editor'].includes(role),
  );
  const canChangeLifecycle = roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin'].includes(role),
  );
  const locationChildren = useMemo(() => {
    const groups = new Map<string, PhysicalLocation[]>();
    for (const item of locations) {
      const parent = item.parentLocationId ?? '';
      groups.set(parent, [...(groups.get(parent) ?? []), item]);
    }
    return groups;
  }, [locations]);

  const refresh = useCallback(async () => {
    if (!tenantId) return;
    setError('');
    try {
      const [placeResult, siteResult] = await Promise.all([
        api<Page<GeospatialPlace>>(`/api/v1/tenants/${tenantId}/places?limit=100`),
        api<Page<PhysicalSite>>(`/api/v1/tenants/${tenantId}/sites?limit=100`),
      ]);
      setPlaces(placeResult.data.items);
      setSites(siteResult.data.items);
      const nextSite = siteResult.data.items.some((site) => site.siteId === selectedSite)
        ? selectedSite
        : (siteResult.data.items[0]?.siteId ?? '');
      setSelectedSite(nextSite);
      if (nextSite) {
        const [locationResult, assetResult] = await Promise.all([
          api<Page<PhysicalLocation>>(`/api/v1/tenants/${tenantId}/sites/${nextSite}/locations`),
          api<Page<PhysicalSupportAsset>>(
            `/api/v1/tenants/${tenantId}/sites/${nextSite}/support-assets`,
          ),
        ]);
        setLocations(locationResult.data.items);
        setAssets(assetResult.data.items);
      } else {
        setLocations([]);
        setAssets([]);
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Inventory could not be loaded.');
    }
  }, [tenantId, selectedSite]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  async function submit(
    event: FormEvent<HTMLFormElement>,
    path: string,
    body: unknown,
    label: string,
  ) {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(path, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify(body),
      });
      setNotice(`${label} created and audited.`);
      form.reset();
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : `${label} could not be created.`);
    } finally {
      setBusy(false);
    }
  }

  async function changeLifecycle(
    resource: { [key: string]: unknown },
    path: string,
    status: 'ACTIVE' | 'RESTRICTED' | 'RETIRED',
  ) {
    const version = Number(resource.rowVersion);
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/${path}`, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${version}"`,
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify({ status }),
      });
      setNotice(`${path.split('/')[0].replaceAll('-', ' ')} changed to ${status.toLowerCase()}.`);
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Lifecycle transition failed.');
    } finally {
      setBusy(false);
    }
  }

  async function saveEdit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!editing) return;
    const { kind, resource } = editing;
    const id =
      kind === 'places'
        ? (resource as GeospatialPlace).placeId
        : kind === 'sites'
          ? (resource as PhysicalSite).siteId
          : kind === 'locations'
            ? (resource as PhysicalLocation).locationId
            : (resource as PhysicalSupportAsset).supportAssetId;
    let body: unknown;
    if (kind === 'places') {
      const place = resource as GeospatialPlace;
      body = {
        name: editName,
        code: place.code,
        kind: place.kind,
        parentPlaceId: place.parentPlaceId,
        address: place.address,
        centroid: place.centroid,
        boundary: place.boundary,
        source: place.source,
      };
    } else if (kind === 'sites') {
      const site = resource as PhysicalSite;
      body = {
        placeId: site.placeId,
        siteCode: site.siteCode,
        name: editName,
        timezone: site.timezone,
        boundary: site.boundary,
      };
    } else if (kind === 'locations') {
      const location = resource as PhysicalLocation;
      body = {
        parentLocationId: location.parentLocationId,
        locationCode: location.locationCode,
        name: editName,
        kind: location.kind,
        centroid: location.centroid,
        boundary: location.boundary,
      };
    } else {
      const asset = resource as PhysicalSupportAsset;
      body = {
        parentSupportAssetId: asset.parentSupportAssetId,
        kind: asset.kind,
        assetCode: asset.assetCode,
        name: editName,
        geometry: asset.geometry,
      };
    }
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/${kind}/${id}`, {
        method: 'PATCH',
        headers: { 'X-CSRF-Token': csrf, 'If-Match': `"${resource.rowVersion}"` },
        body: JSON.stringify(body),
      });
      setEditing(null);
      setNotice('Inventory updated and audited.');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Inventory could not be updated.');
    } finally {
      setBusy(false);
    }
  }

  async function moveSelectedLocation(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const location = locations.find((item) => item.locationId === movingLocation);
    if (!location) return;
    const data = new FormData(event.currentTarget);
    const parentLocationId = String(data.get('newParent') ?? '') || null;
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/locations/${location.locationId}/move`, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${location.rowVersion}"`,
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify({ parentLocationId }),
      });
      setNotice('Location moved and audited.');
      setMovingLocation('');
      await refresh();
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Location could not be moved.');
    } finally {
      setBusy(false);
    }
  }

  function beginEdit(kind: InventoryKind, resource: EditableInventory) {
    setEditing({ kind, resource });
    setEditName(resource.name);
  }

  function renderTree(parentId: string | undefined, depth = 0): JSX.Element[] {
    return (locationChildren.get(parentId ?? '') ?? []).map((location) => (
      <li key={location.locationId}>
        <span>
          <strong>{location.name}</strong>{' '}
          <span className="muted">
            {location.kind} · {location.locationCode} · {location.status.toLowerCase()}
          </span>
        </span>
        {canChangeLifecycle && location.status !== 'RETIRED' && (
          <button
            className="button secondary"
            type="button"
            disabled={busy}
            onClick={() =>
              void changeLifecycle(
                location as unknown as Record<string, unknown>,
                `locations/${location.locationId}/lifecycle`,
                location.status === 'ACTIVE' ? 'RESTRICTED' : 'ACTIVE',
              )
            }
          >
            {location.status === 'ACTIVE' ? 'Restrict' : 'Restore'}
          </button>
        )}
        {canChangeLifecycle && location.status !== 'RETIRED' && (
          <button
            className="button secondary"
            type="button"
            disabled={busy}
            onClick={() =>
              void changeLifecycle(
                location as unknown as Record<string, unknown>,
                `locations/${location.locationId}/lifecycle`,
                'RETIRED',
              )
            }
          >
            Retire
          </button>
        )}
        {canEdit && (
          <button
            className="button secondary"
            type="button"
            disabled={busy}
            onClick={() => beginEdit('locations', location)}
          >
            Edit
          </button>
        )}
        {depth < 12 && (locationChildren.get(location.locationId)?.length ?? 0) > 0 && (
          <ul>{renderTree(location.locationId, depth + 1)}</ul>
        )}
      </li>
    ));
  }

  return (
    <section className="card" aria-labelledby="inventory-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">D03 · D04 physical inventory</p>
          <h2 id="inventory-heading">Places and facilities</h2>
        </div>
        <button className="button secondary" type="button" onClick={() => void refresh()}>
          Refresh inventory
        </button>
      </div>
      <div className="grid">
        <article>
          <h3>Places</h3>
          {canEdit && (
            <form
              className="stack"
              onSubmit={(event) => {
                const data = new FormData(event.currentTarget);
                void submit(
                  event,
                  `/api/v1/tenants/${tenantId}/places`,
                  {
                    name: data.get('name'),
                    code: data.get('code') || undefined,
                    kind: data.get('kind'),
                    address: {
                      line1: data.get('line1') || undefined,
                      locality: data.get('locality') || undefined,
                      region: data.get('region') || undefined,
                      postalCode: data.get('postalCode') || undefined,
                      countryCode: data.get('countryCode') || undefined,
                    },
                    centroid:
                      data.get('latitude') && data.get('longitude')
                        ? {
                            latitude: Number(data.get('latitude')),
                            longitude: Number(data.get('longitude')),
                          }
                        : undefined,
                  },
                  'Place',
                );
              }}
            >
              <label className="field">
                <span>Place name</span>
                <input name="name" required maxLength={200} />
              </label>
              <label className="field">
                <span>Code (optional)</span>
                <input name="code" maxLength={64} />
              </label>
              <label className="field">
                <span>Kind</span>
                <select name="kind">
                  <option>ADDRESS</option>
                  <option>PREMISES</option>
                  <option>ADMIN_BOUNDARY</option>
                  <option>LANDMARK</option>
                  <option>OTHER</option>
                </select>
              </label>
              <label className="field">
                <span>Address line</span>
                <input name="line1" maxLength={200} />
              </label>
              <label className="field">
                <span>Locality</span>
                <input name="locality" maxLength={120} />
              </label>
              <div className="grid">
                <label className="field">
                  <span>Latitude</span>
                  <input name="latitude" type="number" min="-90" max="90" step="any" />
                </label>
                <label className="field">
                  <span>Longitude</span>
                  <input name="longitude" type="number" min="-180" max="180" step="any" />
                </label>
              </div>
              <button className="button" type="submit" disabled={busy}>
                Create place
              </button>
            </form>
          )}
          <ul className="workspace-list">
            {places.map((place) => (
              <li key={place.placeId}>
                <div>
                  <strong>{place.name}</strong>
                  <p className="muted">
                    {place.kind} · {place.code ?? 'no code'} · {place.status.toLowerCase()}
                  </p>
                  {place.address?.line1 && (
                    <p>
                      {place.address.line1}
                      {place.address.locality ? `, ${place.address.locality}` : ''}
                    </p>
                  )}
                </div>
                {canEdit && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => beginEdit('places', place)}
                  >
                    Edit
                  </button>
                )}
                {canChangeLifecycle && place.status !== 'RETIRED' && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void changeLifecycle(
                        place as unknown as Record<string, unknown>,
                        `places/${place.placeId}/lifecycle`,
                        place.status === 'ACTIVE' ? 'RESTRICTED' : 'ACTIVE',
                      )
                    }
                  >
                    Change status
                  </button>
                )}
                {canChangeLifecycle && place.status !== 'RETIRED' && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void changeLifecycle(
                        place as unknown as Record<string, unknown>,
                        `places/${place.placeId}/lifecycle`,
                        'RETIRED',
                      )
                    }
                  >
                    Retire
                  </button>
                )}
              </li>
            ))}
          </ul>
          {places.length === 0 && <p className="muted">No places yet.</p>}
        </article>

        <article>
          <h3>Sites</h3>
          {canEdit && (
            <form
              className="stack"
              onSubmit={(event) => {
                const data = new FormData(event.currentTarget);
                void submit(
                  event,
                  `/api/v1/tenants/${tenantId}/sites`,
                  {
                    siteCode: data.get('siteCode'),
                    name: data.get('name'),
                    timezone: data.get('timezone') || 'UTC',
                    placeId: data.get('placeId') || undefined,
                  },
                  'Site',
                );
              }}
            >
              <label className="field">
                <span>Site code</span>
                <input name="siteCode" required maxLength={64} />
              </label>
              <label className="field">
                <span>Site name</span>
                <input name="name" required maxLength={200} />
              </label>
              <label className="field">
                <span>Timezone</span>
                <input name="timezone" defaultValue="UTC" maxLength={100} />
              </label>
              <label className="field">
                <span>Address place</span>
                <select name="placeId">
                  <option value="">No linked place</option>
                  {places
                    .filter((place) => place.status === 'ACTIVE')
                    .map((place) => (
                      <option key={place.placeId} value={place.placeId}>
                        {place.name}
                      </option>
                    ))}
                </select>
              </label>
              <button className="button" type="submit" disabled={busy}>
                Create site
              </button>
            </form>
          )}
          <label className="field">
            <span>Site hierarchy</span>
            <select value={selectedSite} onChange={(event) => setSelectedSite(event.target.value)}>
              <option value="">Select site</option>
              {sites.map((site) => (
                <option key={site.siteId} value={site.siteId}>
                  {site.name} ({site.siteCode})
                </option>
              ))}
            </select>
          </label>
          <ul className="workspace-list">
            {sites.map((site) => (
              <li key={site.siteId}>
                <div>
                  <strong>{site.name}</strong>
                  <p className="muted">
                    {site.siteCode} · {site.timezone} · {site.status.toLowerCase()}
                  </p>
                </div>
                {canEdit && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => beginEdit('sites', site)}
                  >
                    Edit
                  </button>
                )}
                {canChangeLifecycle && site.status !== 'RETIRED' && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void changeLifecycle(
                        site as unknown as Record<string, unknown>,
                        `sites/${site.siteId}/lifecycle`,
                        site.status === 'ACTIVE' ? 'RESTRICTED' : 'ACTIVE',
                      )
                    }
                  >
                    Change status
                  </button>
                )}
                {canChangeLifecycle && site.status !== 'RETIRED' && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() =>
                      void changeLifecycle(
                        site as unknown as Record<string, unknown>,
                        `sites/${site.siteId}/lifecycle`,
                        'RETIRED',
                      )
                    }
                  >
                    Retire
                  </button>
                )}
              </li>
            ))}
          </ul>
          {sites.length === 0 && <p className="muted">No sites yet.</p>}
        </article>
      </div>

      {selectedSite && (
        <div className="grid">
          <article>
            <h3>Location hierarchy</h3>
            {canEdit && (
              <form
                className="stack"
                onSubmit={(event) => {
                  const data = new FormData(event.currentTarget);
                  void submit(
                    event,
                    `/api/v1/tenants/${tenantId}/sites/${selectedSite}/locations`,
                    {
                      parentLocationId: data.get('parentLocationId') || undefined,
                      locationCode: data.get('locationCode'),
                      name: data.get('name'),
                      kind: data.get('kind'),
                    },
                    'Location',
                  );
                }}
              >
                <label className="field">
                  <span>Parent location</span>
                  <select name="parentLocationId">
                    <option value="">Root location</option>
                    {locations.map((location) => (
                      <option key={location.locationId} value={location.locationId}>
                        {location.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  <span>Location code</span>
                  <input name="locationCode" required maxLength={64} />
                </label>
                <label className="field">
                  <span>Location name</span>
                  <input name="name" required maxLength={200} />
                </label>
                <label className="field">
                  <span>Kind</span>
                  <select name="kind">
                    <option>BUILDING</option>
                    <option>FLOOR</option>
                    <option>ROOM</option>
                    <option>ZONE</option>
                    <option>RACK</option>
                    <option>CABINET</option>
                    <option>ENCLOSURE</option>
                    <option>OTHER</option>
                  </select>
                </label>
                <button className="button" type="submit" disabled={busy}>
                  Add location
                </button>
              </form>
            )}
            {locations.length ? (
              <ul className="location-tree">{renderTree(undefined)}</ul>
            ) : (
              <p className="muted">No locations for this site yet.</p>
            )}
            {canEdit && locations.length > 0 && (
              <form className="stack" onSubmit={(event) => void moveSelectedLocation(event)}>
                <label className="field">
                  <span>Move location</span>
                  <select
                    required
                    value={movingLocation}
                    onChange={(event) => setMovingLocation(event.target.value)}
                  >
                    <option value="">Select location</option>
                    {locations.map((location) => (
                      <option key={location.locationId} value={location.locationId}>
                        {location.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  <span>New parent</span>
                  <select name="newParent">
                    <option value="">Make a root location</option>
                    {locations
                      .filter((location) => location.locationId !== movingLocation)
                      .map((location) => (
                        <option key={location.locationId} value={location.locationId}>
                          {location.name}
                        </option>
                      ))}
                  </select>
                </label>
                <button
                  className="button secondary"
                  type="submit"
                  disabled={busy || !movingLocation}
                >
                  Move location
                </button>
              </form>
            )}
          </article>
          <article>
            <h3>Support assets</h3>
            {canEdit && (
              <form
                className="stack"
                onSubmit={(event) => {
                  const data = new FormData(event.currentTarget);
                  let geometry: GeoJsonGeometry | undefined;
                  const rawGeometry = String(data.get('geometry') ?? '').trim();
                  if (rawGeometry) {
                    try {
                      geometry = JSON.parse(rawGeometry) as GeoJsonGeometry;
                    } catch {
                      setError('Geometry must be valid GeoJSON.');
                      return;
                    }
                  }
                  void submit(
                    event,
                    `/api/v1/tenants/${tenantId}/sites/${selectedSite}/support-assets`,
                    {
                      parentSupportAssetId: data.get('parentSupportAssetId') || undefined,
                      kind: data.get('kind'),
                      assetCode: data.get('assetCode'),
                      name: data.get('name'),
                      geometry,
                    },
                    'Support asset',
                  );
                }}
              >
                <label className="field">
                  <span>Parent support asset</span>
                  <select name="parentSupportAssetId">
                    <option value="">No parent</option>
                    {assets.map((asset) => (
                      <option key={asset.supportAssetId} value={asset.supportAssetId}>
                        {asset.name}
                      </option>
                    ))}
                  </select>
                </label>
                <label className="field">
                  <span>Kind</span>
                  <select name="kind">
                    <option>DUCT</option>
                    <option>POLE</option>
                    <option>TRENCH</option>
                    <option>CONDUIT</option>
                    <option>OTHER</option>
                  </select>
                </label>
                <label className="field">
                  <span>Asset code</span>
                  <input name="assetCode" required maxLength={64} />
                </label>
                <label className="field">
                  <span>Support asset name</span>
                  <input name="name" required maxLength={200} />
                </label>
                <label className="field">
                  <span>Geometry (optional GeoJSON)</span>
                  <textarea
                    name="geometry"
                    rows={3}
                    placeholder='{"type":"Point","coordinates":[-122.3,47.6]}'
                  />
                </label>
                <button className="button" type="submit" disabled={busy}>
                  Register support asset
                </button>
              </form>
            )}
            <ul className="workspace-list">
              {assets.map((asset) => (
                <li key={asset.supportAssetId}>
                  <div>
                    <strong>{asset.name}</strong>
                    <p className="muted">
                      {asset.kind} · {asset.assetCode} · {asset.status.toLowerCase()}
                    </p>
                  </div>
                  {canEdit && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() => beginEdit('support-assets', asset)}
                    >
                      Edit
                    </button>
                  )}
                  {canChangeLifecycle && asset.status !== 'RETIRED' && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void changeLifecycle(
                          asset as unknown as Record<string, unknown>,
                          `support-assets/${asset.supportAssetId}/lifecycle`,
                          asset.status === 'ACTIVE' ? 'RESTRICTED' : 'ACTIVE',
                        )
                      }
                    >
                      Change status
                    </button>
                  )}
                  {canChangeLifecycle && asset.status !== 'RETIRED' && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() =>
                        void changeLifecycle(
                          asset as unknown as Record<string, unknown>,
                          `support-assets/${asset.supportAssetId}/lifecycle`,
                          'RETIRED',
                        )
                      }
                    >
                      Retire
                    </button>
                  )}
                </li>
              ))}
            </ul>
            {assets.length === 0 && <p className="muted">No support assets for this site yet.</p>}
          </article>
        </div>
      )}
      {editing && (
        <form
          className="stack"
          aria-label="Edit inventory record"
          onSubmit={(event) => void saveEdit(event)}
        >
          <label className="field">
            <span>Updated name</span>
            <input
              required
              maxLength={200}
              value={editName}
              onChange={(event) => setEditName(event.target.value)}
            />
          </label>
          <div className="section-heading">
            <span className="muted">
              Optimistic concurrency version {editing.resource.rowVersion}
            </span>
            <button className="button" type="submit" disabled={busy}>
              Save inventory changes
            </button>
            <button className="button secondary" type="button" onClick={() => setEditing(null)}>
              Cancel edit
            </button>
          </div>
        </form>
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
        Inventory access is checked again by D02 and D03/D04 database contracts on every request.
      </p>
    </section>
  );
}
