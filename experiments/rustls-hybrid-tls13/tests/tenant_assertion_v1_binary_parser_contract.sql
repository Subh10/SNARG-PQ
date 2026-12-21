-- Independent PostgreSQL PL/pgSQL decoder contract for SNARG-PQ tenant assertion v1.
-- Disposable CI-only parser: independently reads bytes and does not call Rust.
-- Signature verification remains a separate pgsodium contract.

CREATE OR REPLACE FUNCTION pg_temp.snarg_decode_tenant_assertion_v1(p_payload bytea)
RETURNS jsonb
LANGUAGE plpgsql
AS $function$
DECLARE
    v_offset integer := 0;
    v_len integer;
    v_value numeric;
    v_text text;
    v_actor integer;
    v_issued numeric;
    v_expires numeric;
    v_result jsonb := '{}'::jsonb;
    v_field text;
    v_max integer;
BEGIN
    IF p_payload IS NULL OR octet_length(p_payload) > 939 THEN
        RAISE EXCEPTION 'payload too large or null' USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_payload) < 10 THEN
        RAISE EXCEPTION 'truncated envelope' USING ERRCODE = '22000';
    END IF;
    IF substring(p_payload FROM 1 FOR 8) <> convert_to('SNARGTID', 'UTF8') THEN
        RAISE EXCEPTION 'invalid magic' USING ERRCODE = '22000';
    END IF;
    v_offset := 8;
    IF get_byte(p_payload, v_offset) <> 1 OR get_byte(p_payload, v_offset + 1) <> 1 THEN
        RAISE EXCEPTION 'unsupported version or algorithm' USING ERRCODE = '22000';
    END IF;
    v_offset := v_offset + 2;

    -- Length-prefixed UTF-8 fields: field order and limits are fixed by v1.
    FOREACH v_field IN ARRAY ARRAY['tenant_id','subject_id','issuer','audience','key_id','operation_scope']
    LOOP
        v_max := CASE v_field
            WHEN 'tenant_id' THEN 128 WHEN 'subject_id' THEN 256
            WHEN 'issuer' THEN 128 WHEN 'audience' THEN 128
            WHEN 'key_id' THEN 64 ELSE 128 END;
        IF v_offset + 2 > octet_length(p_payload) THEN
            RAISE EXCEPTION 'truncated length for %', v_field USING ERRCODE = '22000';
        END IF;
        v_len := get_byte(p_payload, v_offset) * 256 + get_byte(p_payload, v_offset + 1);
        v_offset := v_offset + 2;
        IF v_len < 1 OR v_len > v_max OR v_offset + v_len > octet_length(p_payload) THEN
            RAISE EXCEPTION 'invalid length for %', v_field USING ERRCODE = '22000';
        END IF;
        IF position(decode('00','hex') IN substring(p_payload FROM v_offset + 1 FOR v_len)) > 0 THEN
            RAISE EXCEPTION 'NUL in %', v_field USING ERRCODE = '22000';
        END IF;
        BEGIN
            v_text := convert_from(substring(p_payload FROM v_offset + 1 FOR v_len), 'UTF8');
        EXCEPTION WHEN character_not_in_repertoire OR untranslatable_character THEN
            RAISE EXCEPTION 'invalid UTF-8 in %', v_field USING ERRCODE = '22021';
        END;
        v_result := v_result || jsonb_build_object(v_field, v_text);
        v_offset := v_offset + v_len;
        IF v_field = 'subject_id' THEN
            IF v_offset >= octet_length(p_payload) THEN
                RAISE EXCEPTION 'missing actor type' USING ERRCODE = '22000';
            END IF;
            v_actor := get_byte(p_payload, v_offset);
            IF v_actor NOT BETWEEN 1 AND 3 THEN
                RAISE EXCEPTION 'invalid actor type' USING ERRCODE = '22000';
            END IF;
            v_result := v_result || jsonb_build_object('actor_type', v_actor);
            v_offset := v_offset + 1;
        END IF;
    END LOOP;

    -- issued_at and expires_at are unsigned big-endian u64 values.
    IF v_offset + 16 > octet_length(p_payload) THEN
        RAISE EXCEPTION 'truncated timestamps' USING ERRCODE = '22000';
    END IF;
    v_issued := 0;
    FOR v_len IN 0..7 LOOP
        v_issued := v_issued * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_offset := v_offset + 8;
    v_expires := 0;
    FOR v_len IN 0..7 LOOP
        v_expires := v_expires * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_offset := v_offset + 8;
    IF v_expires <= v_issued OR v_expires - v_issued > 60 THEN
        RAISE EXCEPTION 'invalid assertion lifetime' USING ERRCODE = '22000';
    END IF;
    v_result := v_result || jsonb_build_object('issued_at', v_issued::text, 'expires_at', v_expires::text);

    -- backend_pid u32 and transaction_id u64.
    v_value := 0;
    FOR v_len IN 0..3 LOOP
        IF v_offset + v_len >= octet_length(p_payload) THEN
            RAISE EXCEPTION 'truncated backend pid' USING ERRCODE = '22000';
        END IF;
        v_value := v_value * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_result := v_result || jsonb_build_object('backend_pid', v_value::text);
    v_offset := v_offset + 4;
    v_value := 0;
    FOR v_len IN 0..7 LOOP
        IF v_offset + v_len >= octet_length(p_payload) THEN
            RAISE EXCEPTION 'truncated transaction id' USING ERRCODE = '22000';
        END IF;
        v_value := v_value * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_result := v_result || jsonb_build_object('transaction_id', v_value::text);
    v_offset := v_offset + 8;

    IF v_offset + 56 <> octet_length(p_payload) THEN
        RAISE EXCEPTION 'invalid fixed-field remainder or trailing bytes' USING ERRCODE = '22000';
    END IF;
    v_result := v_result || jsonb_build_object(
        'nonce', encode(substring(p_payload FROM v_offset + 1 FOR 32), 'hex')
    );
    v_offset := v_offset + 32;
    v_value := 0;
    FOR v_len IN 0..7 LOOP
        v_value := v_value * 256 + get_byte(p_payload, v_offset + v_len);
    END LOOP;
    v_result := v_result || jsonb_build_object('membership_version', v_value::text);
    v_offset := v_offset + 8;
    v_result := v_result || jsonb_build_object(
        'decision_id', encode(substring(p_payload FROM v_offset + 1 FOR 16), 'hex')
    );
    v_offset := v_offset + 16;
    IF v_offset <> octet_length(p_payload) THEN
        RAISE EXCEPTION 'decoder did not consume complete payload' USING ERRCODE = '22000';
    END IF;
    RETURN v_result;
END
$function$;

DO $contract$
DECLARE
    v_payload bytea := decode(
        '534e4152475449440101000c74656e616e742d616c7068610008757365722d31323301001668747470733a2f2f6973737565722e6578616d706c650013736e6172672d70712d706f737467726573716c000a746573742d6b65792d31001574656c656d657472792e6576656e74732e72656164000000006553f100000000006553f13c00001092000000003ade68b100112233445566778899aabbccddeeff00112233445566778899aabbccddeeff0000000000000007102132435465768798a9bacbdcedfe0f',
        'hex'
    );
    v_decoded jsonb;
    v_bad bytea;
    v_i integer;
    v_rejected boolean;
    v_string_offsets integer[] := ARRAY[10,24,35,59,80,92];
    v_string_limits integer[] := ARRAY[128,256,128,128,64,128];
    v_string_names text[] := ARRAY['tenant_id','subject_id','issuer','audience','key_id','operation_scope'];
BEGIN
    v_decoded := pg_temp.snarg_decode_tenant_assertion_v1(v_payload);
    IF octet_length(v_payload) <> 199
       OR v_decoded->>'tenant_id' <> 'tenant-alpha'
       OR v_decoded->>'subject_id' <> 'user-123'
       OR v_decoded->>'actor_type' <> '1'
       OR v_decoded->>'issuer' <> 'https://issuer.example'
       OR v_decoded->>'audience' <> 'snarg-pq-postgresql'
       OR v_decoded->>'key_id' <> 'test-key-1'
       OR v_decoded->>'operation_scope' <> 'telemetry.events.read'
       OR v_decoded->>'issued_at' <> '1700000000'
       OR v_decoded->>'expires_at' <> '1700000060'
       OR v_decoded->>'backend_pid' <> '4242'
       OR v_decoded->>'transaction_id' <> '987654321'
       OR v_decoded->>'nonce' <> '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff'
       OR v_decoded->>'membership_version' <> '7'
       OR v_decoded->>'decision_id' <> '102132435465768798a9bacbdcedfe0f' THEN
        RAISE EXCEPTION 'independent PostgreSQL parser did not extract the published vector exactly';
    END IF;

    -- Every proper prefix must fail; this catches truncation at every byte boundary.
    FOR v_i IN 0..(octet_length(v_payload) - 1) LOOP
        v_rejected := false;
        BEGIN
            PERFORM pg_temp.snarg_decode_tenant_assertion_v1(substring(v_payload FROM 1 FOR v_i));
        EXCEPTION WHEN OTHERS THEN
            v_rejected := true;
        END;
        IF NOT v_rejected THEN
            RAISE EXCEPTION 'parser accepted truncated prefix ending at byte %', v_i;
        END IF;
    END LOOP;

    v_bad := v_payload || decode('00','hex');
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted trailing byte'; END IF;

    v_bad := set_byte(v_payload, 8, 2);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted unsupported version'; END IF;

    v_bad := set_byte(v_payload, 34, 4);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted invalid actor type'; END IF;

    v_bad := set_byte(v_payload, 12, 0);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted embedded NUL'; END IF;

    v_bad := decode(repeat('00', 940), 'hex');
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN
        v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted oversized payload'; END IF;


    -- Complete the shared negative-vector matrix: magic, algorithm, UTF-8,
    -- string length boundaries, and lifetime boundaries.
    v_bad := set_byte(v_payload, 0, get_byte(v_payload, 0) # 1);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted wrong magic'; END IF;

    v_bad := set_byte(v_payload, 9, 2);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted unsupported algorithm'; END IF;

    v_bad := set_byte(v_payload, 37, 255);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted invalid UTF-8'; END IF;

    -- Exercise empty and over-limit length prefixes for every string field,
    -- not only tenant_id. Offsets are the published fixture's fixed prefix layout.
    FOR v_i IN 1..array_length(v_string_offsets, 1) LOOP
        v_bad := set_byte(v_payload, v_string_offsets[v_i], 0);
        v_bad := set_byte(v_bad, v_string_offsets[v_i] + 1, 0);
        v_rejected := false;
        BEGIN
            PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
        EXCEPTION WHEN OTHERS THEN v_rejected := true;
        END;
        IF NOT v_rejected THEN
            RAISE EXCEPTION 'parser accepted zero-length %', v_string_names[v_i];
        END IF;

        v_bad := set_byte(v_payload, v_string_offsets[v_i],
            ((v_string_limits[v_i] + 1) >> 8) & 255);
        v_bad := set_byte(v_bad, v_string_offsets[v_i] + 1,
            (v_string_limits[v_i] + 1) & 255);
        v_rejected := false;
        BEGIN
            PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
        EXCEPTION WHEN OTHERS THEN v_rejected := true;
        END;
        IF NOT v_rejected THEN
            RAISE EXCEPTION 'parser accepted over-limit %', v_string_names[v_i];
        END IF;

        v_bad := set_byte(v_payload, v_string_offsets[v_i] + 2, 0);
        v_rejected := false;
        BEGIN
            PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
        EXCEPTION WHEN OTHERS THEN v_rejected := true;
        END;
        IF NOT v_rejected THEN
            RAISE EXCEPTION 'parser accepted embedded NUL in %', v_string_names[v_i];
        END IF;

        v_bad := set_byte(v_payload, v_string_offsets[v_i] + 2, 255);
        v_rejected := false;
        BEGIN
            PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
        EXCEPTION WHEN OTHERS THEN v_rejected := true;
        END;
        IF NOT v_rejected THEN
            RAISE EXCEPTION 'parser accepted invalid UTF-8 in %', v_string_names[v_i];
        END IF;
    END LOOP;

    -- The final byte of expires_at is at zero-based offset 130 in this vector.
    v_bad := set_byte(v_payload, 130, 0);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted zero assertion lifetime'; END IF;

    v_bad := set_byte(v_payload, 130, 61);
    v_rejected := false;
    BEGIN
        PERFORM pg_temp.snarg_decode_tenant_assertion_v1(v_bad);
    EXCEPTION WHEN OTHERS THEN v_rejected := true;
    END;
    IF NOT v_rejected THEN RAISE EXCEPTION 'parser accepted lifetime over 60 seconds'; END IF;

    RAISE NOTICE 'PASS: independent PostgreSQL decoder matches all v1 fixture fields and rejects all truncations, trailing bytes, bad magic/version/algorithm, actor, UTF-8, string lengths, lifetime, NUL, and oversized payload';
END
$contract$;
