-- Disposable integration fixture for registry-backed Tenant Assertion verification.
-- Not a production migration, runtime API, or authorization grant.

DO $role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='snarg_control_owner') THEN
    CREATE ROLE snarg_control_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
      NOREPLICATION NOBYPASSRLS NOINHERIT;
  END IF;
END
$role$;
CREATE SCHEMA snarg_control AUTHORIZATION snarg_control_owner;
REVOKE ALL ON SCHEMA snarg_control FROM PUBLIC;

SET ROLE snarg_control_owner;
CREATE TABLE snarg_control.trust_anchor_scopes (
  issuer text COLLATE "C" NOT NULL,
  key_id text COLLATE "C" NOT NULL,
  audience text COLLATE "C" NOT NULL,
  PRIMARY KEY (issuer,key_id,audience)
);
CREATE SEQUENCE snarg_control.trust_anchor_version_seq AS bigint;
CREATE TABLE snarg_control.trust_anchor_revisions (
  trust_anchor_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  issuer text COLLATE "C" NOT NULL,
  key_id text COLLATE "C" NOT NULL,
  audience text COLLATE "C" NOT NULL,
  record_version bigint NOT NULL DEFAULT nextval('snarg_control.trust_anchor_version_seq'),
  signature_algorithm smallint NOT NULL CHECK (signature_algorithm=1),
  public_key bytea NOT NULL CHECK (octet_length(public_key)=32),
  valid_from timestamptz NOT NULL,
  valid_until timestamptz NOT NULL,
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','revoked','retired')),
  FOREIGN KEY (issuer,key_id,audience)
    REFERENCES snarg_control.trust_anchor_scopes(issuer,key_id,audience),
  UNIQUE (issuer,key_id,audience,record_version),
  CHECK (valid_until>valid_from)
);
CREATE FUNCTION snarg_control.resolve_trusted_tenant_assertion_anchor(
  p_issuer text,p_key_id text,p_audience text
)
RETURNS TABLE (
  trust_anchor_id bigint,record_version bigint,signature_algorithm smallint,
  public_key bytea,verification_instant timestamptz
)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,snarg_control
AS $resolver$
DECLARE v_now timestamptz; v_count bigint;
BEGIN
  IF current_setting('transaction_isolation')<>'read committed' THEN
    RAISE EXCEPTION 'trusted-anchor resolution requires READ COMMITTED' USING ERRCODE='25001';
  END IF;
  PERFORM 1 FROM snarg_control.trust_anchor_scopes s
   WHERE s.issuer=p_issuer AND s.key_id=p_key_id AND s.audience=p_audience FOR SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'trusted anchor scope is not registered' USING ERRCODE='P0002';
  END IF;
  PERFORM r.trust_anchor_id FROM snarg_control.trust_anchor_revisions r
   WHERE r.issuer=p_issuer AND r.key_id=p_key_id AND r.audience=p_audience
   ORDER BY r.record_version FOR SHARE;
  v_now:=clock_timestamp();
  SELECT count(*) INTO v_count FROM snarg_control.trust_anchor_revisions r
   WHERE r.issuer=p_issuer AND r.key_id=p_key_id AND r.audience=p_audience
     AND r.lifecycle_state='active' AND r.valid_from<=v_now AND v_now<r.valid_until;
  IF v_count<>1 THEN
    RAISE EXCEPTION 'trusted anchor is missing, ineligible, or ambiguous' USING ERRCODE='P0002';
  END IF;
  RETURN QUERY SELECT r.trust_anchor_id,r.record_version,r.signature_algorithm,r.public_key,v_now
   FROM snarg_control.trust_anchor_revisions r
   WHERE r.issuer=p_issuer AND r.key_id=p_key_id AND r.audience=p_audience
     AND r.lifecycle_state='active' AND r.valid_from<=v_now AND v_now<r.valid_until;
END
$resolver$;
REVOKE ALL ON ALL TABLES IN SCHEMA snarg_control FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA snarg_control FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.resolve_trusted_tenant_assertion_anchor(text,text,text) FROM PUBLIC;
RESET ROLE;

INSERT INTO snarg_control.trust_anchor_scopes
 VALUES ('https://issuer.example','test-key-1','snarg-pq-postgresql');
INSERT INTO snarg_control.trust_anchor_revisions
 (issuer,key_id,audience,signature_algorithm,public_key,valid_from,valid_until,lifecycle_state)
 VALUES ('https://issuer.example','test-key-1','snarg-pq-postgresql',1,
  decode('ebc198b8b8bfae7723278c3b31629f29de72829797ccc8c2ccce6d9436a4cff2','hex'),
  clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active');

GRANT USAGE ON SCHEMA snarg_control TO snarg_identity_owner;
GRANT EXECUTE ON FUNCTION snarg_control.resolve_trusted_tenant_assertion_anchor(text,text,text)
 TO snarg_identity_owner;
GRANT USAGE ON SCHEMA snarg_provider TO snarg_identity_owner;
ALTER FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_scope(bytea) OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_scope(bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_scope(bytea) TO snarg_identity_owner;

CREATE FUNCTION snarg_provider.verify_trusted_tenant_assertion_v1(
 p_payload bytea,p_signature bytea
)
RETURNS TABLE(trust_anchor_id bigint,record_version bigint)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path=pg_catalog,snarg_provider,snarg_control
AS $trusted_verifier$
DECLARE v_scope text[]; v_anchor record;
BEGIN
 v_scope:=snarg_provider.snarg_pq_tenant_assertion_v1_scope(p_payload);
 IF v_scope IS NULL OR cardinality(v_scope)<>3 THEN
  RAISE EXCEPTION 'invalid Tenant Assertion v1 payload' USING ERRCODE='22000';
 END IF;
 SELECT * INTO STRICT v_anchor
  FROM snarg_control.resolve_trusted_tenant_assertion_anchor(v_scope[1],v_scope[2],v_scope[3]);
 IF v_anchor.signature_algorithm<>1 THEN
  RAISE EXCEPTION 'unsupported registered signature algorithm' USING ERRCODE='22000';
 END IF;
 IF NOT snarg_provider.snarg_pq_verify_tenant_assertion_v1(
   p_payload,v_anchor.public_key,p_signature) THEN
  RAISE EXCEPTION 'Tenant Assertion v1 signature verification failed' USING ERRCODE='22000';
 END IF;
 RETURN QUERY SELECT v_anchor.trust_anchor_id,v_anchor.record_version;
END
$trusted_verifier$;
ALTER FUNCTION snarg_provider.verify_trusted_tenant_assertion_v1(bytea,bytea)
 OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_provider.verify_trusted_tenant_assertion_v1(bytea,bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_provider.verify_trusted_tenant_assertion_v1(bytea,bytea)
 TO snarg_identity_owner;

SET ROLE snarg_identity_owner;
DO $trusted_checks$
DECLARE
 v_id bigint; v_version bigint;
 v_payload bytea:=decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex');
 v_sig bytea:=decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex');
BEGIN
 SELECT trust_anchor_id,record_version INTO v_id,v_version
  FROM snarg_provider.verify_trusted_tenant_assertion_v1(v_payload,v_sig);
 IF v_id IS NULL OR v_version<>1 THEN RAISE EXCEPTION 'wrong trusted revision evidence'; END IF;
 BEGIN
  PERFORM * FROM snarg_provider.verify_trusted_tenant_assertion_v1(v_payload,decode('00','hex'));
  RAISE EXCEPTION 'accepted malformed signature';
 EXCEPTION WHEN SQLSTATE '22000' THEN NULL; END;
 BEGIN
  PERFORM * FROM snarg_provider.verify_trusted_tenant_assertion_v1(set_byte(v_payload,82,ascii('u')),v_sig);
  RAISE EXCEPTION 'accepted unknown key selector';
 EXCEPTION WHEN SQLSTATE 'P0002' THEN NULL; END;
 BEGIN
  PERFORM * FROM snarg_provider.verify_trusted_tenant_assertion_v1(set_byte(v_payload,12,ascii('T')),v_sig);
  RAISE EXCEPTION 'accepted tampered signed bytes';
 EXCEPTION WHEN SQLSTATE '22000' THEN NULL; END;
END
$trusted_checks$;
RESET ROLE;

SET ROLE snarg_identity_runtime;
DO $runtime_denial$
BEGIN
 BEGIN
  PERFORM * FROM snarg_provider.verify_trusted_tenant_assertion_v1(decode('00','hex'),decode('00','hex'));
  RAISE EXCEPTION 'ordinary runtime unexpectedly executed trusted verifier';
 EXCEPTION WHEN insufficient_privilege THEN NULL; END;
END
$runtime_denial$;
RESET ROLE;

UPDATE snarg_control.trust_anchor_revisions SET lifecycle_state='revoked'
 WHERE issuer='https://issuer.example' AND key_id='test-key-1'
 AND audience='snarg-pq-postgresql';
SET ROLE snarg_identity_owner;
DO $revoked_denial$
BEGIN
 BEGIN
  PERFORM * FROM snarg_provider.verify_trusted_tenant_assertion_v1(
   decode('534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f','hex'),
   decode('d0d142a796a594ca68a991e4270ac86b0bdf5e91a27a791d70a0ff17938b8f9c6da6d01a4762676f99d69be8f9a813462716cf9d12c39f6f4d7685d116569d01','hex'));
  RAISE EXCEPTION 'accepted revoked trust anchor';
 EXCEPTION WHEN SQLSTATE 'P0002' THEN NULL; END;
END
$revoked_denial$;
RESET ROLE;
