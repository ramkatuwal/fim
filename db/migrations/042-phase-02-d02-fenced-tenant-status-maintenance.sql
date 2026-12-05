-- Up Migration
-- Amendment 003 C1/C2: keep the privileged tenant-status maintenance path
-- inside the D02 policy/scope fence and the D11 tenant audit transaction.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_d02_bootstrap_owner') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_d02_runtime') OR
     NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='fm_migrator') THEN
    RAISE EXCEPTION 'D02 tenant-status maintenance roles are not bootstrapped';
  END IF;
END
$$;

-- A private one-use token lets the trigger distinguish the D02 contract from
-- direct UPDATE, including UPDATEs issued after SET ROLE to a table owner.
SET LOCAL ROLE fm_d02_bootstrap_owner;
CREATE TABLE access._tenant_status_maintenance_permit (
  transaction_id bigint NOT NULL,
  backend_pid integer NOT NULL,
  tenant_id uuid NOT NULL,
  PRIMARY KEY(transaction_id,backend_pid,tenant_id)
);
REVOKE ALL ON access._tenant_status_maintenance_permit FROM PUBLIC;
REVOKE ALL ON access._tenant_status_maintenance_permit FROM fm_api_login,fm_d02_runtime,
  fm_worker_login,fm_schema_owner,fm_migrator;

CREATE FUNCTION access._guard_tenant_status_maintenance_permit()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE v_context text;
BEGIN
  GET DIAGNOSTICS v_context=PG_CONTEXT;
  IF pg_catalog.strpos(pg_catalog.lower(v_context),
       'function access.maintain_tenant_status(')=0 OR session_user<>'fm_migrator' THEN
    RAISE EXCEPTION 'tenant status permit requires the D02 maintenance contract'
      USING ERRCODE='42501';
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION access._guard_tenant_status_maintenance_permit() OWNER TO fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access._guard_tenant_status_maintenance_permit() FROM PUBLIC;
CREATE TRIGGER tenant_status_permit_requires_d02_contract
  BEFORE INSERT ON access._tenant_status_maintenance_permit
  FOR EACH ROW EXECUTE FUNCTION access._guard_tenant_status_maintenance_permit();

CREATE FUNCTION access._consume_tenant_status_maintenance_permit()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
BEGIN
  IF NEW.status IS DISTINCT FROM OLD.status THEN
    DELETE FROM access._tenant_status_maintenance_permit
     WHERE transaction_id=pg_catalog.txid_current()
       AND backend_pid=pg_catalog.pg_backend_pid()
       AND tenant_id=OLD.id;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'tenant status change requires the D02 maintenance contract'
        USING ERRCODE='42501';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
ALTER FUNCTION access._consume_tenant_status_maintenance_permit() OWNER TO fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access._consume_tenant_status_maintenance_permit() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION access._consume_tenant_status_maintenance_permit() TO fm_schema_owner;

CREATE FUNCTION access.maintain_tenant_status(
  p_tenant_id uuid,
  p_expected_status text,
  p_expected_row_version bigint,
  p_new_status text,
  p_request_id text,
  p_reason text
) RETURNS bigint LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $$
DECLARE
  v_context_tenant uuid;
  v_current_status text;
  v_current_version bigint;
  v_new_version bigint;
  v_event jsonb;
BEGIN
  -- This is an offline operational contract, not an application/API command.
  IF session_user <> 'fm_migrator' THEN
    RAISE EXCEPTION 'tenant status maintenance is unavailable' USING ERRCODE='42501';
  END IF;
  BEGIN
    v_context_tenant:=NULLIF(pg_catalog.current_setting('app.tenant_id',true),'')::uuid;
  EXCEPTION WHEN SQLSTATE '22P02' THEN
    RAISE EXCEPTION 'tenant status maintenance scope is invalid' USING ERRCODE='42501';
  END;
  IF p_tenant_id IS NULL OR v_context_tenant IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'tenant status maintenance scope is unavailable' USING ERRCODE='42501';
  END IF;
  IF p_expected_status IS NULL OR p_expected_status NOT IN ('ACTIVE','SUSPENDED','ARCHIVED') OR
     p_new_status IS NULL OR p_new_status NOT IN ('ACTIVE','SUSPENDED','ARCHIVED') OR
     p_expected_row_version IS NULL OR p_expected_row_version < 1 OR
     p_expected_status=p_new_status OR
     p_request_id IS NULL OR length(btrim(p_request_id)) NOT BETWEEN 1 AND 128 OR
     p_reason IS NULL OR length(btrim(p_reason)) NOT BETWEEN 1 AND 2000 THEN
    RAISE EXCEPTION 'tenant status maintenance request is invalid' USING ERRCODE='22023';
  END IF;

  -- R2 order: policy pin -> exclusive tenant scope fence/epoch -> tenant row.
  PERFORM 1 FROM access.outbox_recovery_policy_guard WHERE guard_id=true FOR SHARE;
  INSERT INTO access.outbox_recovery_scope_guard(scope_kind,scope_id)
    VALUES('TENANT',p_tenant_id) ON CONFLICT DO NOTHING;
  UPDATE access.outbox_recovery_scope_guard
     SET authorization_epoch=authorization_epoch+1,updated_at=pg_catalog.clock_timestamp()
   WHERE scope_kind='TENANT' AND scope_id=p_tenant_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'tenant authorization fence is unavailable' USING ERRCODE='42501';
  END IF;

  SELECT status,row_version INTO v_current_status,v_current_version
    FROM access.tenant WHERE id=p_tenant_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'tenant status maintenance target is unavailable' USING ERRCODE='PT404';
  END IF;
  IF v_current_status IS DISTINCT FROM p_expected_status OR
     v_current_version IS DISTINCT FROM p_expected_row_version THEN
    RAISE EXCEPTION 'tenant status maintenance version is stale' USING ERRCODE='40001';
  END IF;

  INSERT INTO access._tenant_status_maintenance_permit(transaction_id,backend_pid,tenant_id)
    VALUES(pg_catalog.txid_current(),pg_catalog.pg_backend_pid(),p_tenant_id);
  UPDATE access.tenant
     SET status=p_new_status,row_version=row_version+1,updated_at=pg_catalog.clock_timestamp()
   WHERE id=p_tenant_id
   RETURNING row_version INTO v_new_version;
  DELETE FROM access._tenant_status_maintenance_permit
   WHERE transaction_id=pg_catalog.txid_current()
     AND backend_pid=pg_catalog.pg_backend_pid() AND tenant_id=p_tenant_id;

  v_event:=pg_catalog.jsonb_build_object(
    'schemaVersion',1,'tenantId',p_tenant_id,'previousStatus',v_current_status,
    'newStatus',p_new_status,'previousRowVersion',v_current_version,
    'newRowVersion',v_new_version,'authorizationEpochAdvanced',true,
    'operatorRole',session_user,'requestId',btrim(p_request_id),'reason',btrim(p_reason));
  PERFORM audit.append_event('TENANT',p_tenant_id,'access.tenant.status.maintained',1,
    session_user,p_tenant_id::text,btrim(p_request_id),
    pg_catalog.convert_to(v_event::text,'UTF8'));
  RETURN v_new_version;
END
$$;
ALTER FUNCTION access.maintain_tenant_status(uuid,text,bigint,text,text,text)
  OWNER TO fm_d02_bootstrap_owner;
REVOKE ALL ON FUNCTION access.maintain_tenant_status(uuid,text,bigint,text,text,text)
  FROM PUBLIC,fm_api_login,fm_d02_runtime,fm_worker_login,fm_schema_owner;
GRANT EXECUTE ON FUNCTION access.maintain_tenant_status(uuid,text,bigint,text,text,text)
  TO fm_migrator,fm_schema_owner;
RESET ROLE;

-- The SECURITY DEFINER D02 function needs only the status/version columns.
SET LOCAL ROLE fm_schema_owner;
REVOKE UPDATE ON access.tenant FROM fm_d02_bootstrap_owner;
GRANT UPDATE(status,row_version,updated_at) ON access.tenant TO fm_d02_bootstrap_owner;
CREATE TRIGGER tenant_status_requires_d02_maintenance
  BEFORE UPDATE OF status ON access.tenant
  FOR EACH ROW EXECUTE FUNCTION access._consume_tenant_status_maintenance_permit();
RESET ROLE;

-- Forward-only: the controlled operation is audited; do not add a down migration.
