local failure = json.decode(__FAILURE__)
local instructions = {
    CSV_RENAME='Conferma quale colonna ha cambiato nome',
    CSV_KEY_CHANGE='Ripristina la chiave e i ruoli precedenti. Se hai un altro elenco, crealo come elenco distinto',
}
-- The answer to give for a failure of the owner: status, body and, for a wait, its delay. Rebuilt, never reflected.
-- No body means a refusal without a code of the contract.
local function owner_failure(status, after, raw)
    local doc = raw and document(raw)
    if doc and not matches(failure,doc) then doc = nil end
    if status == 408 then status = 503 end -- nginx closes the connection on 408 without sending the answer
    if waits(status) then
        return status, doc and doc.status == 'WAITING' and canonical(doc) or plain_failure(status), delay(after)
    end
    if doc then
        -- A closed wait from a mixed release is not a terminal conflict.
        if doc.status == 'WAITING' and (status == 409 or status == 422) then
            return 503, canonical(doc), delay(after)
        end
        if doc.status == 'WAITING' then return status, plain_failure(status) end
        doc.instruction = instructions[doc.code]
        return status, canonical(doc)
    end
    -- Without a verdict of the owner these come from identity, permissions or a service still starting.
    if status == 401 or status == 403 or status == 404 then return 503, plain_failure(503), delay(after) end
    return status
end
local function whole(reader, limit)
    local parts, size = {}, 0
    while reader do
        local part, err = reader(math.min(16384,limit+1-size))
        if err then return end
        if not part or #part == 0 then return table.concat(parts), size end
        size = size + #part
        if size > limit then return end
        parts[#parts+1] = part
    end
end
