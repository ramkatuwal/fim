-- Up Migration
-- geography has no geography && geography operator. Use PostGIS' indexed
-- geography intersection predicate for place bbox filters.
GRANT CREATE ON SCHEMA geospatial TO fm_d03_command_owner;
SET LOCAL ROLE fm_d03_command_owner;
CREATE OR REPLACE FUNCTION geospatial.list_places(
  p_tenant_id uuid, p_principal_id uuid, p_query text, p_kind text,
  p_parent_id uuid, p_status text, p_west double precision, p_south double precision,
  p_east double precision, p_north double precision, p_limit integer, p_after uuid
) RETURNS TABLE(resource jsonb, last_id uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog
AS $$
BEGIN
  PERFORM geospatial._assert_authorized(p_tenant_id, p_principal_id, 'place.read');
  IF p_limit < 1 OR p_limit > 100 THEN
    RAISE EXCEPTION 'invalid page limit' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY
  SELECT geospatial._place_json(p), p.id
    FROM geospatial.place p
   WHERE p.tenant_id = p_tenant_id
     AND (p_query IS NULL OR p.name ILIKE '%' || p_query || '%' OR p.code ILIKE '%' || p_query || '%')
     AND (p_kind IS NULL OR p.kind = p_kind)
     AND (p_parent_id IS NULL OR p.parent_place_id = p_parent_id)
     AND (p_status IS NULL OR p.status = p_status)
     AND (p_after IS NULL OR p.id > p_after)
     AND (p_west IS NULL OR
       (p.boundary IS NOT NULL AND public.ST_Intersects(p.boundary, public.ST_MakeEnvelope(
         p_west, p_south, p_east, p_north, 4326)::public.geography)) OR
       (p.centroid IS NOT NULL AND public.ST_Intersects(p.centroid, public.ST_MakeEnvelope(
         p_west, p_south, p_east, p_north, 4326)::public.geography))
     )
   ORDER BY p.id
   LIMIT p_limit + 1;
END
$$;
RESET ROLE;
REVOKE CREATE ON SCHEMA geospatial FROM fm_d03_command_owner;

-- Forward-only migration: recovery uses restore or a reviewed forward fix.
