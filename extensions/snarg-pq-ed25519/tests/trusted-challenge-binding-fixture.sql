-- Composed Tenant Assertion v1 verification + one-time challenge binding.
-- TEST FIXTURE ONLY. No production migration, runtime grant, or authorization decision.

CREATE FUNCTION snarg_control.tenant_assertion_v1_nonce_sha256(p_payload bytea)
RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT
SET search_path=pg_catalog,snarg_control
AS $nonce_digest$
DECLARE
  v_offset integer := 10;
  v_len integer;
  v_i integer;
BEGIN
  IF octet_length(p_payload)>939 OR octet_length(p_payload)<10
     OR substring(p_payload FROM 1 FOR 8)<>convert_to('SNARGTID','UTF8')
     OR get_byte(p_payload,8)<>1 OR get_byte(p_payload,9)<>1 THEN
    RAISE EXCEPTION 'invalid Tenant Assertion v1 envelope' USING ERRCODE='22000';
  END IF;
  FOR v_i IN 1..6 LOOP
    IF v_offset+2>octet_length(p_payload) THEN
      RAISE EXCEPTION 'truncated Tenant Assertion v1 string' USING ERRCODE='22000';
    END IF;
    v_len:=get_byte(p_payload,v_offset)*256+get_byte(p_payload,v_offset+1);
    IF v_len<1 OR v_offset+2+v_len>octet_length(p_payload) THEN
      RAISE EXCEPTION 'invalid Tenant Assertion v1 string length' USING ERRCODE='22000';
    END IF;
    v_offset:=v_offset+2+v_len;
    IF v_i=2 THEN v_offset:=v_offset+1; END IF;
  END LOOP;
  v_offset:=v_offset+16+4+8;
  IF v_offset+32>octet_length(p_payload) THEN
    RAISE EXCEPTION 'truncated Tenant Assertion v1 nonce' USING ERRCODE='22000';
  END IF;
  RETURN pg_catalog.sha256(substring(p_payload FROM v_offset+1 FOR 32));
END
$nonce_digest$;
REVOKE ALL ON FUNCTION snarg_control.tenant_assertion_v1_nonce_sha256(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_control.tenant_assertion_v1_nonce_sha256(bytea)
  TO snarg_identity_owner;

GRANT EXECUTE ON FUNCTION snarg_control.issue_tenant_assertion_challenge(bytea,text,text)
  TO snarg_identity_owner;
GRANT EXECUTE ON FUNCTION snarg_control.consume_tenant_assertion_challenge(bytea,text,text)
  TO snarg_identity_owner;

ALTER FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(bytea)
  OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(bytea)
  TO snarg_identity_owner;

-- Stronger fixture entry point: authenticate the original bytes, compare the
-- signed execution claims to this live transaction without lossy conversion,
-- and only then delegate to the challenge-consuming composition below.
CREATE FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1_bound(
  p_payload bytea,p_signature bytea
)
RETURNS TABLE(
  trust_anchor_id bigint,
  record_version bigint,
  challenge_id bigint,
  backend_pid integer,
  transaction_id text
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,snarg_provider,snarg_control
AS $claim_bound$
DECLARE
  v_anchor_id bigint;
  v_record_version bigint;
  v_execution_context text[];
BEGIN
  SELECT verified.trust_anchor_id,verified.record_version
    INTO STRICT v_anchor_id,v_record_version
    FROM snarg_provider.verify_trusted_tenant_assertion_v1(p_payload,p_signature) AS verified;

  v_execution_context:=
    snarg_provider.snarg_pq_tenant_assertion_v1_execution_context(p_payload);
  IF v_execution_context IS NULL OR cardinality(v_execution_context)<>2 THEN
    RAISE EXCEPTION 'Tenant Assertion v1 execution claims are malformed'
      USING ERRCODE='22000';
  END IF;

  -- Decimal text comparison preserves the full unsigned u32/u64 values.
  -- Neither claim is converted through signed bigint or floating point.
  IF v_execution_context[1] IS DISTINCT FROM pg_backend_pid()::text
     OR v_execution_context[2] IS DISTINCT FROM pg_current_xact_id()::text THEN
    RAISE EXCEPTION 'signed backend/transaction claims do not match live PostgreSQL context'
      USING ERRCODE='28000';
  END IF;

  RETURN QUERY
    SELECT bound.trust_anchor_id,bound.record_version,bound.challenge_id,
           bound.backend_pid,bound.transaction_id
      FROM snarg_provider.verify_and_consume_tenant_assertion_v1(p_payload,p_signature)
        AS bound;
END
$claim_bound$;
ALTER FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1_bound(bytea,bytea)
  OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1_bound(bytea,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1_bound(bytea,bytea)
  TO snarg_identity_owner;

CREATE FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1(
  p_payload bytea,p_signature bytea
)
RETURNS TABLE(
  trust_anchor_id bigint,
  record_version bigint,
  challenge_id bigint,
  backend_pid integer,
  transaction_id text
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,snarg_provider,snarg_control
AS $composed$
DECLARE
  v_scope text[];
  v_anchor_id bigint;
  v_record_version bigint;
  v_challenge_id bigint;
  v_backend_pid integer;
  v_transaction_id text;
BEGIN
  v_scope:=snarg_provider.snarg_pq_tenant_assertion_v1_scope(p_payload);
  IF v_scope IS NULL OR cardinality(v_scope)<>3 THEN
    RAISE EXCEPTION 'invalid Tenant Assertion v1 payload' USING ERRCODE='22000';
  END IF;

  -- Authenticate exact original bytes before consuming the one-time challenge.
  SELECT verified.trust_anchor_id,verified.record_version INTO STRICT v_anchor_id,v_record_version
    FROM snarg_provider.verify_trusted_tenant_assertion_v1(p_payload,p_signature) AS verified;

  SELECT consumed.consumed_challenge_id,consumed.backend_pid,consumed.transaction_id
    INTO STRICT v_challenge_id,v_backend_pid,v_transaction_id
    FROM snarg_control.consume_tenant_assertion_challenge(
      snarg_control.tenant_assertion_v1_nonce_sha256(p_payload),v_scope[1],v_scope[3]) AS consumed;

  IF v_backend_pid<>pg_backend_pid()
     OR v_transaction_id<>pg_current_xact_id()::text THEN
    RAISE EXCEPTION 'challenge consumption escaped verifier transaction binding'
      USING ERRCODE='25000';
  END IF;

  RETURN QUERY SELECT v_anchor_id,v_record_version,v_challenge_id,
                      v_backend_pid,v_transaction_id;
END
$composed$;
ALTER FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1(bytea,bytea)
  OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1(bytea,bytea)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_provider.verify_and_consume_tenant_assertion_v1(bytea,bytea)
  TO snarg_identity_owner;

-- Challenge digest corresponds to the 32-byte nonce embedded in the signed vector.
SELECT * FROM snarg_control.issue_tenant_assertion_challenge(
  decode('4773d12e2371bb935b9a0f5439b4a1c3ad3f2414b86980f8418d1cfabdfadfef','hex'),
  'https://issuer.example','snarg-pq-postgresql'
);

-- The fixed signed vector has deliberately stale execution claims.
-- The bound entry point must reject it before the underlying challenge is consumed;
-- the existing retry test below proves the same challenge remains pending.
SET ROLE snarg_identity_owner;
DO $claim_mismatch$
DECLARE
  v_payload bytea:=decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex');
  v_sig bytea:=decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex');
BEGIN
  BEGIN
    PERFORM * FROM snarg_provider.verify_and_consume_tenant_assertion_v1_bound(v_payload,v_sig);
    RAISE EXCEPTION 'stale signed execution claims unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE '28000' THEN NULL;
  END;
END
$claim_mismatch$;
RESET ROLE;

-- Invalid signatures must not consume the challenge.
SET ROLE snarg_identity_owner;
DO $invalid_signature$
DECLARE
  v_payload bytea:=decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex');
BEGIN
  BEGIN
    PERFORM * FROM snarg_provider.verify_and_consume_tenant_assertion_v1(v_payload,decode('00','hex'));
    RAISE EXCEPTION 'invalid signature unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE '22000' THEN NULL;
  END;
END
$invalid_signature$;
RESET ROLE;

-- A valid consumption followed by top-level rollback must restore pending state.
BEGIN;
SET LOCAL ROLE snarg_identity_owner;
SELECT * FROM snarg_provider.verify_and_consume_tenant_assertion_v1(
 decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex'),
 decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex'));
ROLLBACK;

-- Retry after rollback must succeed; prove same backend and top-level xid8.
BEGIN;
SET LOCAL ROLE snarg_identity_owner;
DO $retry$
DECLARE
  v_payload bytea:=decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex');
  v_sig bytea:=decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex');
  v_result record;
BEGIN
  SELECT * INTO STRICT v_result
    FROM snarg_provider.verify_and_consume_tenant_assertion_v1(v_payload,v_sig);
  IF v_result.trust_anchor_id IS NULL OR v_result.record_version<>1
     OR v_result.challenge_id IS NULL
     OR v_result.backend_pid<>pg_backend_pid()
     OR v_result.transaction_id<>pg_current_xact_id()::text THEN
    RAISE EXCEPTION 'verified challenge binding evidence mismatch';
  END IF;
END
$retry$;
COMMIT;

-- A committed challenge cannot be replayed.
SET ROLE snarg_identity_owner;
DO $replay$
DECLARE
  v_payload bytea:=decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex');
  v_sig bytea:=decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex');
BEGIN
  BEGIN
    PERFORM * FROM snarg_provider.verify_and_consume_tenant_assertion_v1(v_payload,v_sig);
    RAISE EXCEPTION 'committed challenge replay unexpectedly succeeded';
  EXCEPTION WHEN SQLSTATE '55000' THEN NULL;
  END;
END
$replay$;
RESET ROLE;

-- Ordinary runtime cannot execute the composed verifier.
SET ROLE snarg_identity_runtime;
DO $runtime_denial$
BEGIN
  BEGIN
    PERFORM * FROM snarg_provider.verify_and_consume_tenant_assertion_v1(decode('00','hex'),decode('00','hex'));
    RAISE EXCEPTION 'ordinary runtime unexpectedly executed composed verifier';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END
$runtime_denial$;
RESET ROLE;

-- Revocation remains fail-closed after successful composition.
UPDATE snarg_control.trust_anchor_revisions SET lifecycle_state='revoked'
 WHERE issuer='https://issuer.example' AND key_id='test-key-1'
   AND audience='snarg-pq-postgresql';
SET ROLE snarg_identity_owner;
DO $revoked_denial$
DECLARE
  v_payload bytea:=decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex');
  v_sig bytea:=decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex');
BEGIN
  BEGIN
    PERFORM * FROM snarg_provider.verify_and_consume_tenant_assertion_v1(v_payload,v_sig);
    RAISE EXCEPTION 'revoked trust anchor unexpectedly accepted';
  EXCEPTION WHEN SQLSTATE 'P0002' THEN NULL;
  END;
END
$revoked_denial$;
RESET ROLE;
