-- Typed, immutable model-policy context captured with each execution intent.
-- Existing rows remain NULL and must fail closed at the dispatch authorization gate.
BEGIN;

ALTER TABLE aegis_authority.tool_execution_intents
    ADD COLUMN model_artifact_id text,
    ADD COLUMN data_egress_classification text,
    ADD COLUMN required_tool_capability text;

ALTER TABLE aegis_authority.tool_execution_intents
    ADD CONSTRAINT execution_intent_model_context_complete
    CHECK (
        (model_artifact_id IS NULL AND data_egress_classification IS NULL AND required_tool_capability IS NULL)
        OR
        (
            model_artifact_id IS NOT NULL AND length(btrim(model_artifact_id)) BETWEEN 1 AND 512
            AND data_egress_classification IS NOT NULL
            AND data_egress_classification IN ('private', 'approved', 'public')
            AND required_tool_capability IS NOT NULL
            AND length(btrim(required_tool_capability)) BETWEEN 1 AND 256
        )
    );

CREATE FUNCTION aegis_authority.guard_execution_model_context_update()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.model_artifact_id IS DISTINCT FROM OLD.model_artifact_id
       OR NEW.data_egress_classification IS DISTINCT FROM OLD.data_egress_classification
       OR NEW.required_tool_capability IS DISTINCT FROM OLD.required_tool_capability THEN
        RAISE EXCEPTION 'execution model-policy context is immutable';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER execution_model_context_immutable
    BEFORE UPDATE ON aegis_authority.tool_execution_intents
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.guard_execution_model_context_update();

COMMIT;
