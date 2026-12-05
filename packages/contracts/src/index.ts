export type AuditScopeKind = 'TENANT' | 'PLATFORM';

export type PermissionKey =
  | 'platform.tenant.provision'
  | 'platform.status.read'
  | 'audit.platform.read'
  | 'organization.read'
  | 'organization.create'
  | 'organization.update'
  | 'workspace.read'
  | 'workspace.create'
  | 'workspace.update'
  | 'membership.read'
  | 'membership.manage'
  | 'role.assign'
  | 'audit.tenant.read'
  | 'place.read'
  | 'place.create'
  | 'place.update'
  | 'place.lifecycle'
  | 'site.read'
  | 'site.create'
  | 'site.update'
  | 'site.lifecycle'
  | 'location.read'
  | 'location.create'
  | 'location.update'
  | 'location.lifecycle'
  | 'support_asset.read'
  | 'support_asset.create'
  | 'support_asset.update'
  | 'support_asset.lifecycle'
  | 'equipment.read'
  | 'equipment.create'
  | 'equipment.update'
  | 'equipment.install'
  | 'equipment.lifecycle'
  | 'equipment.replace'
  | 'physical_port.read'
  | 'physical_port.create'
  | 'physical_port.update'
  | 'physical_port.lifecycle'
  | 'physical_port.replace'
  | 'fiber.read'
  | 'fiber.cable.create'
  | 'fiber.cable.update'
  | 'fiber.cable.lifecycle'
  | 'fiber.connect'
  | 'fiber.splice'
  | 'fiber.patch'
  | 'fiber.splitter.manage'
  | 'fiber.trace';

export type FixedRole =
  | 'platform_operator'
  | 'platform_audit_reader'
  | 'tenant_owner'
  | 'tenant_admin'
  | 'tenant_editor'
  | 'tenant_viewer'
  | 'audit_reader';

export interface SafePrincipal {
  principalId: string;
  displayName?: string;
  status: 'ACTIVE' | 'DISABLED';
}

export interface TenantMembershipSummary {
  tenantId: string;
  slug: string;
  displayName: string;
  roleKeys: FixedRole[];
  membershipVersion: number;
}

export interface OutboxEnvelope<TPayload = unknown> {
  eventId: string;
  producerDomain: 'D01' | 'D02' | 'D03' | 'D04' | 'D05' | 'D12';
  aggregateType: string;
  aggregateId: string;
  aggregateVersion: number;
  eventType: string;
  schemaVersion: 1;
  scopeKind: AuditScopeKind;
  scopeId: string;
  occurredAt: string;
  correlationId: string;
  payload: TPayload;
}

export interface WorkspaceEventPayload {
  tenantId: string;
  workspaceId: string;
  organizationId: string;
  name: string;
  rowVersion: number;
}

export interface ApiErrorBody {
  code: string;
  message: string;
  correlationId: string;
  fieldErrors?: Record<string, string[]>;
}

export interface Page<T> {
  items: T[];
  nextCursor?: string;
}

export type PlaceKind = 'ADDRESS' | 'PREMISES' | 'ADMIN_BOUNDARY' | 'LANDMARK' | 'OTHER';
export type PlaceStatus = 'ACTIVE' | 'RESTRICTED' | 'RETIRED';
export type SiteStatus = 'ACTIVE' | 'RESTRICTED' | 'RETIRED';
export type LocationKind =
  | 'BUILDING'
  | 'FLOOR'
  | 'ROOM'
  | 'ZONE'
  | 'RACK'
  | 'CABINET'
  | 'ENCLOSURE'
  | 'OTHER';
export type SupportAssetKind = 'DUCT' | 'POLE' | 'TRENCH' | 'CONDUIT' | 'OTHER';
export type PhysicalStatus = 'ACTIVE' | 'RESTRICTED' | 'RETIRED';
export type ConnectivityState = 'UNREFERENCED' | 'REFERENCEABLE';
export type EquipmentLifecycle =
  | 'PROPOSED'
  | 'INSTALLED'
  | 'STORED'
  | 'RESTRICTED'
  | 'RETIRED'
  | 'REPLACED';
export type PortLifecycle = 'PROPOSED' | 'ACTIVE' | 'RESTRICTED' | 'RETIRED' | 'REPLACED';
export type EquipmentCategory = 'ACTIVE' | 'PASSIVE' | 'SUPPORT';

export interface GeoPoint {
  latitude: number;
  longitude: number;
}

export interface GeoJsonGeometry {
  type: 'Point' | 'LineString' | 'MultiLineString' | 'Polygon' | 'MultiPolygon';
  coordinates: unknown;
}

export interface PlaceAddress {
  line1?: string;
  line2?: string;
  locality?: string;
  region?: string;
  postalCode?: string;
  countryCode?: string;
}

export interface GeospatialPlace {
  placeId: string;
  tenantId: string;
  parentPlaceId?: string;
  code?: string;
  name: string;
  kind: PlaceKind;
  address?: PlaceAddress;
  centroid?: GeoPoint;
  boundary?: GeoJsonGeometry;
  source?: string;
  status: PlaceStatus;
  rowVersion: number;
}

export interface PhysicalSite {
  siteId: string;
  tenantId: string;
  placeId?: string;
  siteCode: string;
  name: string;
  timezone: string;
  boundary?: GeoJsonGeometry;
  status: SiteStatus;
  connectivityState: ConnectivityState;
  rowVersion: number;
}

export interface PhysicalLocation {
  locationId: string;
  tenantId: string;
  siteId: string;
  parentLocationId?: string;
  locationCode: string;
  name: string;
  kind: LocationKind;
  centroid?: GeoPoint;
  boundary?: GeoJsonGeometry;
  status: PhysicalStatus;
  connectivityState: ConnectivityState;
  rowVersion: number;
}

export interface PhysicalSupportAsset {
  supportAssetId: string;
  tenantId: string;
  siteId: string;
  parentSupportAssetId?: string;
  assetCode: string;
  name: string;
  kind: SupportAssetKind;
  geometry?: GeoJsonGeometry;
  status: PhysicalStatus;
  connectivityState: ConnectivityState;
  rowVersion: number;
}

export interface EquipmentTypeVersion {
  typeKey: string;
  typeVersion: number;
  displayName: string;
  category: EquipmentCategory;
  capabilities: Record<string, unknown>;
  catalogVersion: number;
  assignable: boolean;
}

export interface PhysicalEquipment {
  equipmentId: string;
  tenantId: string;
  equipmentTypeKey: string;
  equipmentTypeVersion: number;
  displayName?: string;
  manufacturer?: string;
  model?: string;
  serialNumber?: string;
  assetTag?: string;
  parentEquipmentId?: string;
  specifications: Record<string, unknown>;
  specificationSchemaVersion: number;
  currentInstallation?: {
    installationId: string;
    locationId: string;
    siteId: string;
    installedAt: string;
    installedBy: string;
    reason?: string;
    rowVersion: number;
  };
  lifecycle: EquipmentLifecycle;
  connectivityState: ConnectivityState;
  rowVersion: number;
}

export interface PhysicalInstallation {
  installationId: string;
  tenantId: string;
  equipmentId: string;
  locationId: string;
  siteId: string;
  installedAt: string;
  removedAt?: string;
  reason?: string;
  installedBy: string;
  removedBy?: string;
  rowVersion: number;
}

export interface PhysicalPort {
  portId: string;
  tenantId: string;
  equipmentId: string;
  portKey: string;
  label?: string;
  portType: 'OPTICAL' | 'ELECTRICAL' | 'OTHER';
  connector: string;
  direction: 'IN' | 'OUT' | 'BIDIRECTIONAL' | 'UNKNOWN';
  fiberMode: 'SINGLE_MODE' | 'MULTI_MODE' | 'UNKNOWN';
  wavelengthNm?: number;
  reachM?: number;
  opticalProvenance?: string;
  lifecycle: PortLifecycle;
  connectivityState: ConnectivityState;
  rowVersion: number;
}

export type FiberCableType =
  | 'OUTSIDE_PLANT'
  | 'INSIDE_PLANT'
  | 'DROP'
  | 'FEEDER'
  | 'DISTRIBUTION'
  | 'PATCH_CORD'
  | 'OTHER';
export type FiberStatus = 'ACTIVE' | 'RESTRICTED' | 'RETIRED';
export type FiberType = 'SINGLE_MODE' | 'MULTI_MODE' | 'UNKNOWN';

export interface FiberStrandEnd {
  strandEndId: string;
  endCode: 'A' | 'B';
}

export interface FiberStrand {
  strandId: string;
  tenantId: string;
  cableId: string;
  tubeId: string;
  tubeNumber: string;
  strandNumber: string;
  color?: string;
  fiberType: FiberType;
  status: 'ACTIVE' | 'RETIRED';
  rowVersion: number;
  ends: FiberStrandEnd[];
  predecessorStrandId?: string;
  successorStrandId?: string;
}

export interface FiberTube {
  tubeId: string;
  cableId: string;
  tubeNumber: string;
  color?: string;
  rowVersion: number;
  strandCount: number;
}

export interface FiberCable {
  cableId: string;
  tenantId: string;
  cableCode: string;
  name: string;
  cableType: FiberCableType;
  route?: GeoJsonGeometry;
  placeId?: string;
  placeRowVersion?: number;
  supportAssetId?: string;
  supportAssetRowVersion?: number;
  specifications: Record<string, unknown>;
  provenance: Record<string, unknown>;
  status: FiberStatus;
  rowVersion: number;
  createdAt: string;
  updatedAt: string;
  retiredAt?: string;
  retirementReason?: string;
  predecessorCableId?: string;
  successorCableId?: string;
  tubeCount: number;
  strandCount: number;
}

export type GeospatialEventType = 'place.created' | 'place.updated' | 'place.lifecycle.changed';

export type PhysicalEventType =
  | 'site.created'
  | 'site.updated'
  | 'site.lifecycle.changed'
  | 'site.reference_marked'
  | 'location.created'
  | 'location.updated'
  | 'location.moved'
  | 'location.lifecycle.changed'
  | 'location.reference_marked'
  | 'support_asset.created'
  | 'support_asset.updated'
  | 'support_asset.lifecycle.changed'
  | 'support_asset.reference_marked'
  | 'equipment.created'
  | 'equipment.updated'
  | 'equipment.installed'
  | 'equipment.moved'
  | 'equipment.removed'
  | 'equipment.lifecycle.changed'
  | 'equipment.replaced'
  | 'equipment.reference_marked'
  | 'physical_port.created'
  | 'physical_port.updated'
  | 'physical_port.lifecycle.changed'
  | 'physical_port.replaced'
  | 'physical_port.reference_marked';
