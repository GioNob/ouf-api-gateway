BEGIN;

CREATE SCHEMA IF NOT EXISTS ouf_source_api;

CREATE TABLE IF NOT EXISTS ouf_source_api.binding_rate (
    binding_key text PRIMARY KEY,
    calls timestamptz[] NOT NULL DEFAULT '{}'
);

CREATE OR REPLACE FUNCTION ouf_source_api.charge(p_key text, p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
DECLARE
    window_calls timestamptz[];
    instant timestamptz;
    call_count integer;
BEGIN
    IF p_key IS NULL OR p_key !~ '^[0-9a-f]{64}$' OR p_limit IS NULL OR p_limit NOT BETWEEN 1 AND 6000 THEN
        RAISE EXCEPTION 'invalid binding rate parameters';
    END IF;

    INSERT INTO ouf_source_api.binding_rate (binding_key) VALUES (p_key) ON CONFLICT DO NOTHING;
    SELECT calls INTO STRICT window_calls FROM ouf_source_api.binding_rate WHERE binding_key = p_key FOR UPDATE;
    -- Use the authority clock and retain charges across a backward clock adjustment.
    instant := greatest(clock_timestamp(), window_calls[cardinality(window_calls)]);
    SELECT ARRAY(SELECT stamp FROM unnest(window_calls) AS calls(stamp)
                 WHERE stamp > instant - interval '60 seconds' ORDER BY stamp) INTO window_calls;
    call_count := cardinality(window_calls);
    IF call_count >= p_limit THEN
        RETURN ceil(extract(epoch FROM window_calls[call_count - p_limit + 1] + interval '60 seconds' - instant));
    END IF;

    UPDATE ouf_source_api.binding_rate SET calls = array_append(window_calls, instant) WHERE binding_key = p_key;
    RETURN 0;
END;
$$;

REVOKE ALL ON FUNCTION ouf_source_api.charge(text, integer) FROM PUBLIC;

COMMIT;
