import type {
  FiberCable,
  FiberCableType,
  FiberStrand,
  FiberTube,
  GeoJsonGeometry,
  Page,
} from '@fibermap/contracts';
import type { FormEvent, JSX } from 'react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { rateLimitMessage } from './api-error.js';

interface Props {
  tenantId: string;
  roleKeys: string[];
  csrf: string;
}

interface FiberTrace {
  traceId: string;
  status: string;
  asOf: string | null;
  snapshotAt: string;
  truncated: boolean;
  segments: Array<{
    edgeId: string;
    edgeKind: string;
    edgeVersion: number;
    fromEndpointId: string;
    toEndpointId: string;
    branchId: string;
    branchPosition: number | null;
  }>;
  findings: string[];
  topologyToken?: string;
}

interface FiberPortOccupancy {
  portId: string;
  asOf: string | null;
  currentD04Port: { rowVersion: number; lifecycle: string };
  physicalConnectionCount: number;
  splitterAssignmentCount: number;
  claims: Array<{
    claimId: string;
    claimKind: string;
    status: string;
    version: number;
    endpointRole: string;
    validFrom: string;
    validTo: string | null;
  }>;
  splitterAssignments: Array<{
    groupId: string;
    versionId: string;
    role: string;
    outputPosition: number | null;
  }>;
}

interface LifecycleImpactEndpoint {
  role: string;
  endpointId: string;
  kind: 'STRAND_END' | 'D04_PORT';
  rowVersion: number;
  validFrom: string;
  strandEndId?: string;
  strandId?: string;
  cableId?: string;
  cableCode?: string;
  tubeId?: string;
  tubeNumber?: string;
  strandNumber?: string;
  endCode?: string;
  physicalPortId?: string;
  d04PortRowVersion?: number;
  d04PortKey?: string;
  d04PortLabel?: string;
}

interface LifecycleImpactSplitterEffect {
  groupId: string;
  groupRowVersion: number;
  versionId: string;
  versionNumber: number;
  assignmentId: string;
  endpointId: string;
  physicalPortId: string;
  role: 'INPUT' | 'OUTPUT';
  outputPosition: number | null;
  d04PortRowVersion: number;
  validFrom: string;
}

interface LifecycleImpactClaim {
  claimId: string;
  claimKind: string;
  version: number;
  validFrom: string;
  relatedContext: {
    patchIdentifier?: string;
    spliceAssemblyId?: string;
    spliceAssemblyCode?: string;
    siblingJointClaimIds?: string[];
  };
  endpoints: LifecycleImpactEndpoint[];
  splitterEffects: LifecycleImpactSplitterEffect[];
}

interface LifecycleImpactPage {
  previewId: string;
  operation: 'REPLACE_STRAND' | 'REPLACE_CABLE' | 'RETIRE_CABLE';
  pageNumber: number;
  pageCount: number;
  pageSize: number;
  claimCount: number;
  endpointCount: number;
  splitterEffectCount: number;
  impactDigest: string;
  pageDigest: string;
  pageReceipt: string;
  items: LifecycleImpactClaim[];
  nextCursor?: string | null;
  hasMore: boolean;
}

interface LifecycleImpactSummary {
  previewId: string;
  operation: LifecycleImpactPage['operation'];
  targetKind: 'CABLE' | 'STRAND';
  targetId: string;
  targetVersion: number;
  parentCableId: string;
  parentCableVersion: number;
  impactDigest: string;
  claimCount: number;
  endpointCount: number;
  splitterEffectCount: number;
  pageCount: number;
  pageSize: number;
  expiresAt: string;
}

interface LifecycleCommand {
  operation: LifecycleImpactPage['operation'];
  targetId: string;
  targetVersion: number;
  route: string;
  body: Record<string, unknown>;
  completion: 'REPLACE_STRAND' | 'REPLACE_CABLE' | 'RETIRE_CABLE';
  successMessage: string;
  idempotencyKey: string;
}

interface LifecycleImpactReview {
  summary: LifecycleImpactSummary;
  command: LifecycleCommand;
  currentPage: LifecycleImpactPage;
  cursorHistory: Array<string | null>;
  pageIndex: number;
  acknowledgedPage: number;
  confirmationChecked: boolean;
  confirmationIdempotencyKey: string;
  impactToken?: string;
}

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

const cableTypes: FiberCableType[] = [
  'OUTSIDE_PLANT',
  'INSIDE_PLANT',
  'FEEDER',
  'DISTRIBUTION',
  'DROP',
  'PATCH_CORD',
  'OTHER',
];

export function FiberPanel({ tenantId, roleKeys, csrf }: Props): JSX.Element {
  const [cables, setCables] = useState<FiberCable[]>([]);
  const [selected, setSelected] = useState<FiberCable | null>(null);
  const [tubes, setTubes] = useState<FiberTube[]>([]);
  const [strands, setStrands] = useState<FiberStrand[]>([]);
  const [cableCode, setCableCode] = useState('');
  const [cableName, setCableName] = useState('');
  const [cableType, setCableType] = useState<FiberCableType>('OUTSIDE_PLANT');
  const [routeText, setRouteText] = useState('');
  const [placeId, setPlaceId] = useState('');
  const [supportAssetId, setSupportAssetId] = useState('');
  const [tubeNumber, setTubeNumber] = useState('T01');
  const [strandCount, setStrandCount] = useState('12');
  const [strandColor, setStrandColor] = useState('BLUE');
  const [fiberType, setFiberType] = useState<'SINGLE_MODE' | 'MULTI_MODE' | 'UNKNOWN'>('UNKNOWN');
  const [connectionEndId, setConnectionEndId] = useState('');
  const [connectionPortId, setConnectionPortId] = useState('');
  const [relationshipKind, setRelationshipKind] = useState<'PATCH' | 'SPLICE'>('PATCH');
  const [relationshipEndA, setRelationshipEndA] = useState('');
  const [relationshipEndB, setRelationshipEndB] = useState('');
  const [relationshipAssemblyId, setRelationshipAssemblyId] = useState('');
  const [patchIdentifier, setPatchIdentifier] = useState('');
  const [spliceAssemblyCode, setSpliceAssemblyCode] = useState('');
  const [splitterMapCode, setSplitterMapCode] = useState('');
  const [splitterEquipmentId, setSplitterEquipmentId] = useState('');
  const [splitterEquipmentVersion, setSplitterEquipmentVersion] = useState('');
  const [splitterInputPortId, setSplitterInputPortId] = useState('');
  const [splitterInputPortVersion, setSplitterInputPortVersion] = useState('');
  const [splitterOutputsText, setSplitterOutputsText] = useState(
    '[{"portId":"","portVersion":1,"position":1}]',
  );
  const [replacementCode, setReplacementCode] = useState('');
  const [replacementName, setReplacementName] = useState('');
  const [traceStartKind, setTraceStartKind] = useState<'STRAND_END' | 'D04_PORT'>('STRAND_END');
  const [traceStartId, setTraceStartId] = useState('');
  const [traceDestinationKind, setTraceDestinationKind] = useState<'STRAND_END' | 'D04_PORT'>(
    'D04_PORT',
  );
  const [traceDestinationId, setTraceDestinationId] = useState('');
  const [traceDirection, setTraceDirection] = useState<'FORWARD' | 'REVERSE'>('FORWARD');
  const [traceAsOf, setTraceAsOf] = useState('');
  const [traceResult, setTraceResult] = useState<FiberTrace | null>(null);
  const [occupancyPortId, setOccupancyPortId] = useState('');
  const [portOccupancy, setPortOccupancy] = useState<FiberPortOccupancy | null>(null);
  const [lifecycleReview, setLifecycleReview] = useState<LifecycleImpactReview | null>(null);
  const [cursor, setCursor] = useState<string | undefined>();
  const [error, setError] = useState('');
  const [notice, setNotice] = useState('');
  const [busy, setBusy] = useState(false);
  const canCreate = roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin', 'tenant_editor'].includes(role),
  );
  const canTrace = roleKeys.some((role) =>
    ['tenant_owner', 'tenant_admin', 'tenant_editor', 'tenant_viewer'].includes(role),
  );
  const canLifecycle = roleKeys.some((role) => ['tenant_owner', 'tenant_admin'].includes(role));

  const refresh = useCallback(
    async (after?: string, append = false) => {
      if (!tenantId) return;
      const page = await api<Page<FiberCable>>(
        `/api/v1/tenants/${tenantId}/fiber/cables?limit=50${after ? `&cursor=${encodeURIComponent(after)}` : ''}`,
      );
      setCables((current) => (append ? [...current, ...page.data.items] : page.data.items));
      setCursor(page.data.nextCursor);
    },
    [tenantId],
  );

  useEffect(() => {
    setSelected(null);
    setTubes([]);
    setStrands([]);
    setLifecycleReview(null);
    setError('');
    void refresh().catch((cause: Error) => setError(cause.message));
  }, [refresh]);

  const routePreview = useMemo(() => routeMap(cables), [cables]);

  async function openCable(cable: FiberCable) {
    setLifecycleReview(null);
    setSelected(cable);
    setError('');
    try {
      const [tubePage, strandPage] = await Promise.all([
        api<Page<FiberTube>>(
          `/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/tubes?limit=100`,
        ),
        api<Page<FiberStrand>>(
          `/api/v1/tenants/${tenantId}/fiber/cables/${cable.cableId}/strands?limit=200`,
        ),
      ]);
      setTubes(tubePage.data.items);
      setStrands(strandPage.data.items);
      setConnectionEndId(strandPage.data.items[0]?.ends[0]?.strandEndId ?? '');
      setRelationshipEndA(strandPage.data.items[0]?.ends[0]?.strandEndId ?? '');
      setRelationshipEndB(strandPage.data.items[0]?.ends[1]?.strandEndId ?? '');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Cable inventory could not be loaded.');
    }
  }

  async function startLifecycleImpactReview(command: LifecycleCommand): Promise<void> {
    setBusy(true);
    setError('');
    setNotice('');
    setLifecycleReview(null);
    try {
      const startPath =
        command.operation === 'REPLACE_STRAND'
          ? `/api/v1/tenants/${tenantId}/fiber/strands/${command.targetId}/lifecycle-impact`
          : `/api/v1/tenants/${tenantId}/fiber/cables/${command.targetId}/lifecycle-impact`;
      const startBody =
        command.operation === 'REPLACE_STRAND' ? {} : { operation: command.operation };
      const started = await api<LifecycleImpactSummary>(startPath, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${command.targetVersion}"`,
          'Idempotency-Key': crypto.randomUUID(),
        },
        body: JSON.stringify(startBody),
      });
      const firstPage = await api<LifecycleImpactPage>(
        `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${started.data.previewId}/claims`,
      );
      setLifecycleReview({
        summary: started.data,
        command,
        currentPage: firstPage.data,
        cursorHistory: [null],
        pageIndex: 0,
        acknowledgedPage: 0,
        confirmationChecked: false,
        confirmationIdempotencyKey: crypto.randomUUID(),
      });
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Lifecycle impact could not be loaded.');
    } finally {
      setBusy(false);
    }
  }

  async function acknowledgeImpactPage(): Promise<void> {
    const review = lifecycleReview;
    if (!review || review.currentPage.pageNumber !== review.acknowledgedPage + 1) return;
    setBusy(true);
    setError('');
    try {
      await api(
        `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${review.summary.previewId}/pages/${review.currentPage.pageNumber}/acknowledge`,
        {
          method: 'POST',
          headers: {
            'X-CSRF-Token': csrf,
            'Idempotency-Key': `fiber-impact-ack-${review.summary.previewId}-${review.currentPage.pageNumber}`,
          },
          body: JSON.stringify({
            pageDigest: review.currentPage.pageDigest,
            pageReceipt: review.currentPage.pageReceipt,
          }),
        },
      );
      if (review.currentPage.nextCursor) {
        const nextPage = await api<LifecycleImpactPage>(
          `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${review.summary.previewId}/claims?cursor=${encodeURIComponent(review.currentPage.nextCursor)}`,
        );
        setLifecycleReview((current) =>
          current && current.summary.previewId === review.summary.previewId
            ? {
                ...current,
                currentPage: nextPage.data,
                cursorHistory: [...current.cursorHistory, review.currentPage.nextCursor ?? null],
                pageIndex: current.pageIndex + 1,
                acknowledgedPage: review.currentPage.pageNumber,
                confirmationChecked: false,
              }
            : current,
        );
      } else {
        setLifecycleReview((current) =>
          current && current.summary.previewId === review.summary.previewId
            ? {
                ...current,
                acknowledgedPage: review.currentPage.pageNumber,
                confirmationChecked: false,
              }
            : current,
        );
      }
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Impact page acknowledgement failed.');
    } finally {
      setBusy(false);
    }
  }

  async function showImpactPage(pageIndex: number): Promise<void> {
    const review = lifecycleReview;
    const cursor = review?.cursorHistory[pageIndex];
    if (!review || cursor === undefined || pageIndex < 0 || pageIndex >= review.summary.pageCount)
      return;
    if (pageIndex === review.pageIndex) return;
    setBusy(true);
    setError('');
    try {
      const page = await api<LifecycleImpactPage>(
        `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${review.summary.previewId}/claims${cursor ? `?cursor=${encodeURIComponent(cursor)}` : ''}`,
      );
      setLifecycleReview((current) =>
        current && current.summary.previewId === review.summary.previewId
          ? { ...current, currentPage: page.data, pageIndex }
          : current,
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Impact page could not be reloaded.');
    } finally {
      setBusy(false);
    }
  }

  async function confirmLifecycleImpact(): Promise<void> {
    const review = lifecycleReview;
    if (
      !review ||
      review.acknowledgedPage !== review.summary.pageCount ||
      !review.confirmationChecked
    ) {
      return;
    }
    setBusy(true);
    setError('');
    try {
      const confirmed = await api<{ impactToken: string; tokenExpiresAt: string }>(
        `/api/v1/tenants/${tenantId}/fiber/lifecycle-impacts/${review.summary.previewId}/confirm`,
        {
          method: 'POST',
          headers: {
            'X-CSRF-Token': csrf,
            'Idempotency-Key': review.confirmationIdempotencyKey,
          },
          body: JSON.stringify({ acknowledgeCompleteImpact: true }),
        },
      );
      setLifecycleReview((current) =>
        current && current.summary.previewId === review.summary.previewId
          ? { ...current, impactToken: confirmed.data.impactToken }
          : current,
      );
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Complete impact could not be confirmed.');
    } finally {
      setBusy(false);
    }
  }

  async function executeReviewedLifecycle(): Promise<void> {
    const review = lifecycleReview;
    if (!review?.impactToken) return;
    setBusy(true);
    setError('');
    try {
      const result = await api<Record<string, unknown>>(review.command.route, {
        method: 'POST',
        headers: {
          'X-CSRF-Token': csrf,
          'If-Match': `"${review.command.targetVersion}"`,
          'If-Service-Impact-Match': review.impactToken,
          'Idempotency-Key': review.command.idempotencyKey,
        },
        body: JSON.stringify(review.command.body),
      });
      setLifecycleReview(null);
      setNotice(review.command.successMessage);
      await refresh();
      if (review.command.completion === 'RETIRE_CABLE') {
        setSelected(null);
        setTubes([]);
        setStrands([]);
      } else if (review.command.completion === 'REPLACE_CABLE') {
        const successor = result.data.cable as FiberCable;
        setSelected(successor);
        await openCable(successor);
      } else if (selected) {
        const current = await api<FiberCable>(
          `/api/v1/tenants/${tenantId}/fiber/cables/${selected.cableId}`,
        );
        setSelected(current.data);
        await openCable(current.data);
      }
    } catch (cause) {
      setError(
        cause instanceof Error
          ? cause.message
          : 'Lifecycle operation failed. Refresh the impact review before retrying.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function restartLifecycleImpactReview(): Promise<void> {
    if (!lifecycleReview) return;
    const command = lifecycleReview.command;
    setBusy(true);
    setError('');
    try {
      const targetVersion =
        command.operation === 'REPLACE_STRAND'
          ? (
              await api<FiberStrand>(
                `/api/v1/tenants/${tenantId}/fiber/strands/${command.targetId}`,
              )
            ).data.rowVersion
          : (await api<FiberCable>(`/api/v1/tenants/${tenantId}/fiber/cables/${command.targetId}`))
              .data.rowVersion;
      await startLifecycleImpactReview({
        ...command,
        targetVersion,
        idempotencyKey: crypto.randomUUID(),
      });
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : 'The lifecycle target could not be refreshed.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function createCable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const route = routeText.trim() ? (JSON.parse(routeText) as GeoJsonGeometry) : undefined;
      const created = await api<FiberCable>(`/api/v1/tenants/${tenantId}/fiber/cables`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          cableCode: cableCode.trim(),
          name: cableName.trim(),
          cableType,
          ...(route ? { route } : {}),
          ...(placeId.trim() ? { placeId: placeId.trim() } : {}),
          ...(supportAssetId.trim() ? { supportAssetId: supportAssetId.trim() } : {}),
        }),
      });
      let currentCable = created.data;
      const count = Number(strandCount);
      if (count > 0) {
        if (!created.etag)
          throw new Error(
            'Cable was created, but its version was not returned; reload before adding inventory.',
          );
        const strandsInput = Array.from({ length: count }, (_, index) => ({
          strandNumber: String(index + 1).padStart(2, '0'),
          color: strandColor || undefined,
          fiberType,
        }));
        const inventory = await api<{ cable: FiberCable }>(
          `/api/v1/tenants/${tenantId}/fiber/cables/${created.data.cableId}/inventory`,
          {
            method: 'POST',
            headers: {
              'X-CSRF-Token': csrf,
              'Idempotency-Key': crypto.randomUUID(),
              'If-Match': created.etag,
            },
            body: JSON.stringify({
              expectedCableVersion: created.data.rowVersion,
              tubes: [{ tubeNumber: tubeNumber.trim(), strands: strandsInput }],
            }),
          },
        );
        currentCable = inventory.data.cable;
      }
      setNotice('Cable and requested strand inventory recorded and audited.');
      setCableCode('');
      setCableName('');
      await refresh();
      await openCable(currentCable);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Cable inventory could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function retireCable() {
    if (!selected) return;
    const reason = window.prompt('Reason for retiring this cable?');
    if (!reason?.trim()) return;
    await startLifecycleImpactReview({
      operation: 'RETIRE_CABLE',
      targetId: selected.cableId,
      targetVersion: selected.rowVersion,
      route: `/api/v1/tenants/${tenantId}/fiber/cables/${selected.cableId}/retire`,
      body: { reason: reason.trim() },
      completion: 'RETIRE_CABLE',
      successMessage: 'Cable retired; history and strand identities were retained.',
      idempotencyKey: crypto.randomUUID(),
    });
  }

  async function replaceStrand(strand: FiberStrand) {
    if (!selected) return;
    const replacementNumber = window.prompt(
      'Replacement strand number',
      String(strands.length + 1).padStart(2, '0'),
    );
    if (!replacementNumber?.trim()) return;
    const reason = window.prompt('Reason for replacing this strand?');
    if (!reason?.trim()) return;
    await startLifecycleImpactReview({
      operation: 'REPLACE_STRAND',
      targetId: strand.strandId,
      targetVersion: strand.rowVersion,
      route: `/api/v1/tenants/${tenantId}/fiber/strands/${strand.strandId}/replace`,
      body: {
        tubeId: strand.tubeId,
        strandNumber: replacementNumber.trim(),
        color: strand.color,
        fiberType: strand.fiberType,
        provenance: {},
        reason: reason.trim(),
      },
      completion: 'REPLACE_STRAND',
      successMessage:
        'Replacement strand received a new identity; predecessor ends remain historical.',
      idempotencyKey: crypto.randomUUID(),
    });
  }

  async function replaceCable(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!selected) return;
    await startLifecycleImpactReview({
      operation: 'REPLACE_CABLE',
      targetId: selected.cableId,
      targetVersion: selected.rowVersion,
      route: `/api/v1/tenants/${tenantId}/fiber/cables/${selected.cableId}/replace`,
      body: {
        successor: {
          cableCode: replacementCode.trim(),
          name: replacementName.trim(),
          cableType: selected.cableType,
          ...(selected.route ? { route: selected.route } : {}),
          ...(selected.placeId ? { placeId: selected.placeId } : {}),
          ...(selected.supportAssetId ? { supportAssetId: selected.supportAssetId } : {}),
        },
        reason: 'Authorized cable replacement',
      },
      completion: 'REPLACE_CABLE',
      successMessage:
        'Replacement cable received a new identity; predecessor history remains available.',
      idempotencyKey: crypto.randomUUID(),
    });
  }

  async function traceTopology(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setTraceResult(null);
    try {
      const parameters = new URLSearchParams({
        startKind: traceStartKind,
        startId: traceStartId.trim(),
        direction: traceDirection,
        destinationKind: traceDestinationKind,
        destinationId: traceDestinationId.trim(),
      });
      if (traceAsOf) parameters.set('asOf', new Date(traceAsOf).toISOString());
      const trace = await api<FiberTrace>(
        `/api/v1/tenants/${tenantId}/fiber/traces?${parameters.toString()}`,
      );
      setTraceResult(trace.data);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Physical trace could not be loaded.');
    } finally {
      setBusy(false);
    }
  }

  async function createTermination(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const portId = connectionPortId.trim();
      const port = await api<{ rowVersion: number }>(`/api/v1/tenants/${tenantId}/ports/${portId}`);
      await api(`/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          claimKind: 'TERMINATION',
          endpointA: { kind: 'STRAND_END', id: connectionEndId },
          endpointB: { kind: 'D04_PORT', id: portId, version: port.data.rowVersion },
          metadata: { provenance: 'FiberPanel termination workflow' },
        }),
      });
      setNotice('Physical termination recorded; port occupancy updated.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Termination could not be recorded.');
    } finally {
      setBusy(false);
    }
  }

  async function createPhysicalRelationship(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      await api(`/api/v1/tenants/${tenantId}/fiber/connections`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          claimKind: relationshipKind,
          endpointA: { kind: 'STRAND_END', id: relationshipEndA },
          endpointB: { kind: 'STRAND_END', id: relationshipEndB },
          metadata:
            relationshipKind === 'SPLICE'
              ? { assemblyId: relationshipAssemblyId }
              : { patchIdentifier, provenance: { source: 'FiberPanel' } },
        }),
      });
      setNotice(
        `${relationshipKind === 'SPLICE' ? 'Splice' : 'Patch'} claim recorded and audited.`,
      );
    } catch (cause) {
      setError(
        cause instanceof Error ? cause.message : 'Physical relationship could not be recorded.',
      );
    } finally {
      setBusy(false);
    }
  }

  async function createSpliceAssembly(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const result = await api<{ assemblyId: string }>(
        `/api/v1/tenants/${tenantId}/fiber/splice-assemblies`,
        {
          method: 'POST',
          headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
          body: JSON.stringify({ assemblyCode: spliceAssemblyCode.trim() }),
        },
      );
      setRelationshipAssemblyId(result.data.assemblyId);
      setNotice(`Splice assembly ${result.data.assemblyId} created.`);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Splice assembly could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function createSplitterMap(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setNotice('');
    try {
      const outputs = JSON.parse(splitterOutputsText) as unknown;
      if (!Array.isArray(outputs)) throw new Error('Output mappings must be a JSON array.');
      await api(`/api/v1/tenants/${tenantId}/fiber/splitter-maps`, {
        method: 'POST',
        headers: { 'X-CSRF-Token': csrf, 'Idempotency-Key': crypto.randomUUID() },
        body: JSON.stringify({
          code: splitterMapCode.trim(),
          splitterEquipmentId: splitterEquipmentId.trim(),
          splitterEquipmentVersion: Number(splitterEquipmentVersion),
          inputPort: {
            portId: splitterInputPortId.trim(),
            portVersion: Number(splitterInputPortVersion),
          },
          outputs,
        }),
      });
      setNotice('Splitter mapping version created and audited.');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Splitter mapping could not be created.');
    } finally {
      setBusy(false);
    }
  }

  async function inspectPortOccupancy(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError('');
    setPortOccupancy(null);
    try {
      const query = traceAsOf
        ? `?asOf=${encodeURIComponent(new Date(traceAsOf).toISOString())}`
        : '';
      const result = await api<FiberPortOccupancy>(
        `/api/v1/tenants/${tenantId}/fiber/ports/${occupancyPortId.trim()}/occupancy${query}`,
      );
      setPortOccupancy(result.data);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : 'Port occupancy could not be loaded.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="card fiber-panel" aria-labelledby="fiber-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">D05-owned plant inventory</p>
          <h2 id="fiber-heading">Fiber cables and strands</h2>
        </div>
        <span className="count">{cables.length} shown</span>
      </div>
      <p className="muted">
        Geometry is an optional GIS view; only D05 connection claims define physical connectivity.
      </p>
      {cables.length > 0 && (
        <figure className="fiber-route-map">
          <svg
            viewBox="0 0 640 180"
            role="img"
            aria-label="Local preview of cable route geometries"
          >
            <rect x="0" y="0" width="640" height="180" rx="12" />
            {routePreview.map((route, index) => (
              <polyline
                key={route.cableId}
                points={route.points}
                className={`route route-${index % 5}`}
              />
            ))}
          </svg>
          <figcaption>
            Local route geometry preview — no external map or tile service required.
          </figcaption>
        </figure>
      )}
      {canCreate && (
        <section className="fiber-connectivity-workflows" aria-labelledby="fiber-mapping-heading">
          <h3 id="fiber-mapping-heading">Splitter and splice setup</h3>
          <form className="fiber-trace-form" onSubmit={(event) => void createSpliceAssembly(event)}>
            <label className="field">
              <span>Splice assembly code</span>
              <input
                required
                maxLength={64}
                value={spliceAssemblyCode}
                onChange={(event) => setSpliceAssemblyCode(event.target.value)}
              />
            </label>
            <button className="button secondary" type="submit" disabled={busy}>
              Create splice assembly
            </button>
          </form>
          <form className="fiber-trace-form" onSubmit={(event) => void createSplitterMap(event)}>
            <h4>Create 1:N splitter mapping</h4>
            <div className="grid">
              <label className="field">
                <span>Mapping code</span>
                <input
                  required
                  maxLength={64}
                  value={splitterMapCode}
                  onChange={(event) => setSplitterMapCode(event.target.value)}
                />
              </label>
              <label className="field">
                <span>D04 splitter equipment UUID</span>
                <input
                  required
                  value={splitterEquipmentId}
                  onChange={(event) => setSplitterEquipmentId(event.target.value)}
                />
              </label>
              <label className="field">
                <span>D04 equipment version</span>
                <input
                  required
                  type="number"
                  min={1}
                  value={splitterEquipmentVersion}
                  onChange={(event) => setSplitterEquipmentVersion(event.target.value)}
                />
              </label>
              <label className="field">
                <span>Input port UUID</span>
                <input
                  required
                  value={splitterInputPortId}
                  onChange={(event) => setSplitterInputPortId(event.target.value)}
                />
              </label>
              <label className="field">
                <span>Input port version</span>
                <input
                  required
                  type="number"
                  min={1}
                  value={splitterInputPortVersion}
                  onChange={(event) => setSplitterInputPortVersion(event.target.value)}
                />
              </label>
            </div>
            <label className="field">
              <span>Output ports JSON (portId, portVersion, position)</span>
              <textarea
                required
                rows={3}
                value={splitterOutputsText}
                onChange={(event) => setSplitterOutputsText(event.target.value)}
              />
            </label>
            <button className="button secondary" type="submit" disabled={busy}>
              Publish splitter mapping
            </button>
          </form>
        </section>
      )}
      {canTrace && (
        <section className="fiber-trace" aria-labelledby="fiber-trace-heading">
          <h3>Port occupancy</h3>
          <form className="fiber-trace-form" onSubmit={(event) => void inspectPortOccupancy(event)}>
            <label className="field">
              <span>D04 optical port UUID</span>
              <input
                required
                value={occupancyPortId}
                onChange={(event) => setOccupancyPortId(event.target.value)}
              />
            </label>
            <button className="button secondary" type="submit" disabled={busy}>
              Inspect occupancy
            </button>
          </form>
          {portOccupancy && (
            <div className="fiber-trace-result" aria-live="polite">
              <p>
                Port {portOccupancy.portId} · {portOccupancy.currentD04Port.lifecycle.toLowerCase()}
                {' · '}
                {portOccupancy.physicalConnectionCount} physical connection(s) ·{' '}
                {portOccupancy.splitterAssignmentCount} splitter assignment(s)
              </p>
              <ul>
                {portOccupancy.claims.map((claim) => (
                  <li key={claim.claimId}>
                    {claim.claimKind.toLowerCase()} · {claim.status.toLowerCase()} · {claim.claimId}
                  </li>
                ))}
                {portOccupancy.splitterAssignments.map((assignment) => (
                  <li key={assignment.groupId + assignment.versionId + assignment.role}>
                    splitter {assignment.role.toLowerCase()}
                    {assignment.outputPosition ? ` · output ${assignment.outputPosition}` : ''} ·{' '}
                    {assignment.groupId}
                  </li>
                ))}
              </ul>
            </div>
          )}
          <h3 id="fiber-trace-heading">Trace physical connectivity</h3>
          <p className="muted">
            Shows recorded physical links and strand continuity. It does not assess optical
            feasibility or service state.
          </p>
          <form className="fiber-trace-form" onSubmit={(event) => void traceTopology(event)}>
            <div className="grid">
              <label className="field">
                <span>Start endpoint type</span>
                <select
                  value={traceStartKind}
                  onChange={(event) =>
                    setTraceStartKind(event.target.value as typeof traceStartKind)
                  }
                >
                  <option value="STRAND_END">Strand end</option>
                  <option value="D04_PORT">D04 optical port</option>
                </select>
              </label>
              <label className="field">
                <span>Start endpoint UUID</span>
                <input
                  required
                  value={traceStartId}
                  onChange={(event) => setTraceStartId(event.target.value)}
                />
              </label>
              <label className="field">
                <span>Direction</span>
                <select
                  value={traceDirection}
                  onChange={(event) =>
                    setTraceDirection(event.target.value as typeof traceDirection)
                  }
                >
                  <option value="FORWARD">Forward</option>
                  <option value="REVERSE">Reverse physical topology</option>
                </select>
              </label>
              <label className="field">
                <span>Destination endpoint type</span>
                <select
                  value={traceDestinationKind}
                  onChange={(event) =>
                    setTraceDestinationKind(event.target.value as typeof traceDestinationKind)
                  }
                >
                  <option value="STRAND_END">Strand end</option>
                  <option value="D04_PORT">D04 optical port</option>
                </select>
              </label>
              <label className="field">
                <span>Destination endpoint UUID</span>
                <input
                  required
                  value={traceDestinationId}
                  onChange={(event) => setTraceDestinationId(event.target.value)}
                />
              </label>
              <label className="field">
                <span>Historical time (optional)</span>
                <input
                  type="datetime-local"
                  value={traceAsOf}
                  onChange={(event) => setTraceAsOf(event.target.value)}
                />
              </label>
            </div>
            <button className="button secondary" type="submit" disabled={busy}>
              {busy ? 'Tracing…' : 'Trace route'}
            </button>
          </form>
          {traceResult && (
            <div className="fiber-trace-result" aria-live="polite">
              <p>
                <strong>{traceResult.status}</strong> · snapshot {traceResult.snapshotAt}
                {traceResult.truncated ? ' · bounded partial result' : ''}
              </p>
              {traceResult.findings.length > 0 && (
                <p>Findings: {traceResult.findings.join(', ')}</p>
              )}
              <ol>
                {traceResult.segments.map((segment) => (
                  <li key={`${segment.edgeKind}:${segment.edgeId}:${segment.fromEndpointId}`}>
                    {segment.edgeKind.replaceAll('_', ' ').toLowerCase()} · v{segment.edgeVersion}
                    {segment.branchPosition ? ` · output ${segment.branchPosition}` : ''}
                  </li>
                ))}
              </ol>
            </div>
          )}
        </section>
      )}
      <div className="fiber-cable-list">
        {cables.length === 0 ? (
          <p className="muted">No fiber cables are registered.</p>
        ) : (
          cables.map((cable) => (
            <article className="fiber-cable-row" key={cable.cableId}>
              <div>
                <strong>{cable.cableCode}</strong>
                <span>{cable.name}</span>
                <span className="status">
                  {cable.status.toLowerCase()} · {cable.strandCount} strands
                </span>
              </div>
              <button
                className="button secondary"
                type="button"
                onClick={() => void openCable(cable)}
              >
                Inspect inventory
              </button>
            </article>
          ))
        )}
      </div>
      {cursor && (
        <button
          className="button secondary"
          type="button"
          onClick={() => void refresh(cursor, true)}
        >
          Load more cables
        </button>
      )}

      {canCreate && (
        <form className="stack fiber-create-form" onSubmit={(event) => void createCable(event)}>
          <h3>Register cable inventory</h3>
          <div className="grid">
            <label className="field">
              <span>Cable code</span>
              <input
                required
                maxLength={64}
                value={cableCode}
                onChange={(event) => setCableCode(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Name</span>
              <input
                required
                maxLength={200}
                value={cableName}
                onChange={(event) => setCableName(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Cable type</span>
              <select
                value={cableType}
                onChange={(event) => setCableType(event.target.value as FiberCableType)}
              >
                {cableTypes.map((item) => (
                  <option key={item}>{item}</option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Optional D03 place UUID</span>
              <input value={placeId} onChange={(event) => setPlaceId(event.target.value)} />
            </label>
            <label className="field">
              <span>Optional D04 support asset UUID</span>
              <input
                value={supportAssetId}
                onChange={(event) => setSupportAssetId(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Tube number</span>
              <input
                maxLength={64}
                value={tubeNumber}
                onChange={(event) => setTubeNumber(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Initial strands in tube</span>
              <input
                type="number"
                min={0}
                max={499}
                value={strandCount}
                onChange={(event) => setStrandCount(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Strand color</span>
              <input
                maxLength={32}
                value={strandColor}
                onChange={(event) => setStrandColor(event.target.value)}
              />
            </label>
            <label className="field">
              <span>Fiber type</span>
              <select
                value={fiberType}
                onChange={(event) => setFiberType(event.target.value as typeof fiberType)}
              >
                <option>UNKNOWN</option>
                <option>SINGLE_MODE</option>
                <option>MULTI_MODE</option>
              </select>
            </label>
          </div>
          <label className="field">
            <span>Optional WGS84 GeoJSON MultiLineString route</span>
            <textarea
              rows={3}
              value={routeText}
              onChange={(event) => setRouteText(event.target.value)}
              placeholder='{"type":"MultiLineString","coordinates":[[[-73.98,40.75],[-73.97,40.76]]]}'
            />
          </label>
          <button className="button" type="submit" disabled={busy}>
            {busy ? 'Saving…' : 'Create cable and inventory'}
          </button>
        </form>
      )}

      {selected && (
        <section className="fiber-detail" aria-labelledby="fiber-detail-heading">
          <div className="section-heading">
            <div>
              <p className="eyebrow">{selected.cableCode}</p>
              <h3 id="fiber-detail-heading">{selected.name}</h3>
            </div>
            <button className="button secondary" type="button" onClick={() => setSelected(null)}>
              Close details
            </button>
          </div>
          {lifecycleReview && (
            <section className="fiber-impact-review" aria-labelledby="fiber-impact-heading">
              <div className="section-heading">
                <div>
                  <p className="eyebrow">Complete lifecycle impact</p>
                  <h4 id="fiber-impact-heading">
                    Review {lifecycleReview.command.operation.toLowerCase().replaceAll('_', ' ')}
                  </h4>
                </div>
                <button
                  className="button secondary"
                  type="button"
                  disabled={busy}
                  onClick={() => setLifecycleReview(null)}
                >
                  Cancel review
                </button>
              </div>
              <p>
                Target {lifecycleReview.command.targetId} · version{' '}
                {lifecycleReview.command.targetVersion}. This review includes{' '}
                {lifecycleReview.summary.claimCount} active claim(s),{' '}
                {lifecycleReview.summary.endpointCount} endpoint(s), and{' '}
                {lifecycleReview.summary.splitterEffectCount} related splitter assignment(s).
              </p>
              <p className="muted">
                This is D05 connectivity impact (claims, typed connections, and splitter context);
                it is not a downstream subscriber-service or optical-feasibility assessment.
              </p>
              {lifecycleReview.command.operation === 'REPLACE_CABLE' &&
                typeof lifecycleReview.command.body.successor === 'object' &&
                lifecycleReview.command.body.successor !== null && (
                  <p>
                    New unconnected successor:{' '}
                    {String(
                      (lifecycleReview.command.body.successor as Record<string, unknown>)
                        .cableCode ?? '',
                    )}{' '}
                    —{' '}
                    {String(
                      (lifecycleReview.command.body.successor as Record<string, unknown>).name ??
                        '',
                    )}
                  </p>
                )}
              <p className="muted">
                Page {lifecycleReview.currentPage.pageNumber} of {lifecycleReview.summary.pageCount}{' '}
                {'·'} Preview expires {new Date(lifecycleReview.summary.expiresAt).toLocaleString()}
                .
              </p>
              {lifecycleReview.currentPage.items.length === 0 ? (
                <p role="status">No active claims or connections are affected.</p>
              ) : (
                <ol
                  className="fiber-impact-claims"
                  aria-label="Affected active connectivity claims"
                >
                  {lifecycleReview.currentPage.items.map((claim) => (
                    <li key={claim.claimId}>
                      <strong>
                        {claim.claimKind.toLowerCase()} · {claim.claimId}
                      </strong>
                      <span> · version {claim.version}</span>
                      <ul>
                        {claim.endpoints.map((endpoint) => (
                          <li key={`${claim.claimId}-${endpoint.role}`}>
                            {endpoint.role}:{' '}
                            {endpoint.kind === 'STRAND_END'
                              ? `${endpoint.cableCode ?? endpoint.cableId ?? 'cable'} / ${endpoint.tubeNumber ?? 'tube'} / ${endpoint.strandNumber ?? endpoint.strandId ?? 'strand'} / end ${endpoint.endCode ?? endpoint.strandEndId}`
                              : `D04 port ${endpoint.d04PortLabel ?? endpoint.d04PortKey ?? endpoint.physicalPortId}`}{' '}
                            · endpoint {endpoint.endpointId} · v{endpoint.rowVersion}
                          </li>
                        ))}
                      </ul>
                      {claim.relatedContext.spliceAssemblyId && (
                        <p className="muted">
                          Splice assembly{' '}
                          {claim.relatedContext.spliceAssemblyCode ??
                            claim.relatedContext.spliceAssemblyId}
                          {claim.relatedContext.siblingJointClaimIds?.length
                            ? ` · related unchanged joints: ${claim.relatedContext.siblingJointClaimIds.join(', ')}`
                            : ''}
                        </p>
                      )}
                      {claim.relatedContext.patchIdentifier && (
                        <p className="muted">Patch: {claim.relatedContext.patchIdentifier}</p>
                      )}
                      {claim.splitterEffects.length > 0 && (
                        <ul aria-label="Related unchanged splitter assignments">
                          {claim.splitterEffects.map((effect) => (
                            <li key={`${claim.claimId}-${effect.assignmentId}`}>
                              Unchanged splitter map {effect.groupId} v{effect.versionNumber} ·{' '}
                              {effect.role.toLowerCase()}
                              {effect.outputPosition ? ` position ${effect.outputPosition}` : ''} ·{' '}
                              D04 port {effect.physicalPortId}
                            </li>
                          ))}
                        </ul>
                      )}
                    </li>
                  ))}
                </ol>
              )}
              <div className="button-row">
                {lifecycleReview.pageIndex > 0 && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void showImpactPage(lifecycleReview.pageIndex - 1)}
                  >
                    Previous page
                  </button>
                )}
                {lifecycleReview.pageIndex < lifecycleReview.acknowledgedPage && (
                  <button
                    className="button secondary"
                    type="button"
                    disabled={busy}
                    onClick={() => void showImpactPage(lifecycleReview.pageIndex + 1)}
                  >
                    Next reviewed page
                  </button>
                )}
                {lifecycleReview.currentPage.pageNumber === lifecycleReview.acknowledgedPage + 1 &&
                  !lifecycleReview.impactToken && (
                    <button
                      className="button secondary"
                      type="button"
                      disabled={busy}
                      onClick={() => void acknowledgeImpactPage()}
                    >
                      {busy ? 'Saving review…' : 'I reviewed this page — continue'}
                    </button>
                  )}
                {lifecycleReview.acknowledgedPage === lifecycleReview.summary.pageCount &&
                  !lifecycleReview.impactToken && (
                    <label className="field">
                      <span>
                        <input
                          type="checkbox"
                          checked={lifecycleReview.confirmationChecked}
                          disabled={busy}
                          onChange={(event) =>
                            setLifecycleReview((current) =>
                              current
                                ? { ...current, confirmationChecked: event.target.checked }
                                : current,
                            )
                          }
                        />{' '}
                        I reviewed all pages and confirm this complete impact set.
                      </span>
                    </label>
                  )}
                {lifecycleReview.acknowledgedPage === lifecycleReview.summary.pageCount &&
                  !lifecycleReview.impactToken && (
                    <button
                      className="button"
                      type="button"
                      disabled={busy || !lifecycleReview.confirmationChecked}
                      onClick={() => void confirmLifecycleImpact()}
                    >
                      {busy ? 'Confirming…' : 'Confirm complete impact'}
                    </button>
                  )}
                {lifecycleReview.impactToken && (
                  <button
                    className="button"
                    type="button"
                    disabled={busy}
                    onClick={() => void executeReviewedLifecycle()}
                  >
                    {busy
                      ? 'Executing…'
                      : `Execute ${lifecycleReview.command.operation.toLowerCase().replaceAll('_', ' ')}`}
                  </button>
                )}
                <button
                  className="button secondary"
                  type="button"
                  disabled={busy}
                  onClick={() => void restartLifecycleImpactReview()}
                >
                  Refresh impact review
                </button>
              </div>
              {lifecycleReview.impactToken && (
                <p role="status">
                  Impact confirmed. Execute before the short-lived confirmation expires.
                </p>
              )}
            </section>
          )}
          <p className="muted">
            {tubes.length} tubes · {strands.length} strands in this page ·{' '}
            {selected.status.toLowerCase()}
          </p>
          <ul className="fiber-tube-list">
            {tubes.map((tube) => (
              <li key={tube.tubeId}>
                {tube.tubeNumber} {tube.color ?? ''} · {tube.strandCount} strands
              </li>
            ))}
          </ul>
          {/* biome-ignore lint/a11y/noNoninteractiveTabindex: Keyboard access is required for the overflow table. */}
          <section className="table-scroll" aria-label="Scrollable strand table" tabIndex={0}>
            <table>
              <caption>Stable strand identifiers and endpoints</caption>
              <thead>
                <tr>
                  <th>Tube</th>
                  <th>Strand</th>
                  <th>Color</th>
                  <th>Fiber type</th>
                  <th>Ends</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {strands.map((strand) => (
                  <tr key={strand.strandId}>
                    <td>{strand.tubeNumber}</td>
                    <td>{strand.strandNumber}</td>
                    <td>{strand.color ?? 'unknown'}</td>
                    <td>{strand.fiberType.toLowerCase().replaceAll('_', ' ')}</td>
                    <td>
                      {strand.ends.map((end) => `${end.endCode}: ${end.strandEndId}`).join(' · ')}
                    </td>
                    <td>
                      {canLifecycle && strand.status === 'ACTIVE' && (
                        <button
                          className="button secondary"
                          type="button"
                          disabled={busy}
                          onClick={() => void replaceStrand(strand)}
                        >
                          Replace strand
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
          {canCreate && selected.status !== 'RETIRED' && strands.length > 0 && (
            <form className="fiber-trace-form" onSubmit={(event) => void createTermination(event)}>
              <h4>Terminate strand end to D04 port</h4>
              <div className="grid">
                <label className="field">
                  <span>Strand end</span>
                  <select
                    required
                    value={connectionEndId}
                    onChange={(event) => setConnectionEndId(event.target.value)}
                  >
                    {strands.flatMap((strand) =>
                      strand.ends.map((end) => (
                        <option key={end.strandEndId} value={end.strandEndId}>
                          {strand.strandNumber} · end {end.endCode} · {end.strandEndId}
                        </option>
                      )),
                    )}
                  </select>
                </label>
                <label className="field">
                  <span>D04 optical port UUID</span>
                  <input
                    required
                    value={connectionPortId}
                    onChange={(event) => setConnectionPortId(event.target.value)}
                  />
                </label>
              </div>
              <button className="button secondary" type="submit" disabled={busy}>
                Record termination
              </button>
            </form>
          )}
          {canCreate && selected.status !== 'RETIRED' && strands.length > 0 && (
            <form
              className="fiber-trace-form"
              onSubmit={(event) => void createPhysicalRelationship(event)}
            >
              <h4>Create patch or splice joint</h4>
              <div className="grid">
                <label className="field">
                  <span>Relationship type</span>
                  <select
                    value={relationshipKind}
                    onChange={(event) =>
                      setRelationshipKind(event.target.value as typeof relationshipKind)
                    }
                  >
                    <option value="PATCH">Patch</option>
                    <option value="SPLICE">Splice joint</option>
                  </select>
                </label>
                <label className="field">
                  <span>First strand end</span>
                  <select
                    required
                    value={relationshipEndA}
                    onChange={(event) => setRelationshipEndA(event.target.value)}
                  >
                    {strands.flatMap((strand) =>
                      strand.ends.map((end) => (
                        <option key={end.strandEndId} value={end.strandEndId}>
                          {strand.strandNumber} · end {end.endCode} · {end.strandEndId}
                        </option>
                      )),
                    )}
                  </select>
                </label>
                <label className="field">
                  <span>Second strand end</span>
                  <select
                    required
                    value={relationshipEndB}
                    onChange={(event) => setRelationshipEndB(event.target.value)}
                  >
                    {strands.flatMap((strand) =>
                      strand.ends.map((end) => (
                        <option key={end.strandEndId} value={end.strandEndId}>
                          {strand.strandNumber} · end {end.endCode} · {end.strandEndId}
                        </option>
                      )),
                    )}
                  </select>
                </label>
                {relationshipKind === 'PATCH' ? (
                  <label className="field">
                    <span>Patch identifier (optional)</span>
                    <input
                      maxLength={128}
                      value={patchIdentifier}
                      onChange={(event) => setPatchIdentifier(event.target.value)}
                    />
                  </label>
                ) : (
                  <label className="field">
                    <span>Splice assembly UUID</span>
                    <input
                      required
                      value={relationshipAssemblyId}
                      onChange={(event) => setRelationshipAssemblyId(event.target.value)}
                    />
                  </label>
                )}
              </div>
              <button className="button secondary" type="submit" disabled={busy}>
                Create {relationshipKind === 'PATCH' ? 'patch' : 'splice joint'}
              </button>
            </form>
          )}
          {canLifecycle && selected.status !== 'RETIRED' && (
            <div className="fiber-lifecycle">
              <button
                className="button secondary"
                type="button"
                disabled={busy}
                onClick={() => void retireCable()}
              >
                Retire cable
              </button>
              <form className="fiber-replace-form" onSubmit={(event) => void replaceCable(event)}>
                <label className="field">
                  <span>Successor cable code</span>
                  <input
                    required
                    maxLength={64}
                    value={replacementCode}
                    onChange={(event) => setReplacementCode(event.target.value)}
                  />
                </label>
                <label className="field">
                  <span>Successor cable name</span>
                  <input
                    required
                    maxLength={200}
                    value={replacementName}
                    onChange={(event) => setReplacementName(event.target.value)}
                  />
                </label>
                <button className="button secondary" type="submit" disabled={busy}>
                  Replace with new cable identity
                </button>
              </form>
            </div>
          )}
        </section>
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
    </section>
  );
}

function routeMap(cables: FiberCable[]): Array<{ cableId: string; points: string }> {
  const paths = cables.flatMap((cable) => {
    const geometry = cable.route;
    if (geometry?.type !== 'MultiLineString' || !Array.isArray(geometry.coordinates)) return [];
    return geometry.coordinates
      .filter(Array.isArray)
      .map((line) => ({ cableId: cable.cableId, line }));
  });
  const coordinates = paths
    .flatMap(({ line }) => line)
    .filter(
      (point): point is number[] =>
        Array.isArray(point) && typeof point[0] === 'number' && typeof point[1] === 'number',
    );
  if (coordinates.length < 2) return [];
  const xs = coordinates.map((point) => point[0] ?? 0);
  const ys = coordinates.map((point) => point[1] ?? 0);
  const minX = Math.min(...xs);
  const maxX = Math.max(...xs);
  const minY = Math.min(...ys);
  const maxY = Math.max(...ys);
  const xSpan = maxX - minX || 1;
  const ySpan = maxY - minY || 1;
  return paths.map(({ cableId, line }) => ({
    cableId,
    points: line
      .map(
        (point) =>
          `${24 + (((point[0] ?? 0) - minX) / xSpan) * 592},${156 - (((point[1] ?? 0) - minY) / ySpan) * 132}`,
      )
      .join(' '),
  }));
}
