local function stop(status, code, actor, message)
    ngx.status = status
    ngx.header.content_type = 'application/json'
    ngx.header['Cache-Control'] = 'no-store'
    local alternatives = cjson.empty_array
    if code == 'ONB_API_PLAINTEXT_FORBIDDEN' then
        alternatives = {{action='CALL_TOOL',tool='source.api.read',arguments={view='OPEN'},reasonCode=code,
            userMessage='Riapri la pratica per ritrovare il modulo THS.'}}
    end
    ngx.say(cjson.encode({code=code,retryable=false,next={contract='ouf.next-step.v1',action='BLOCKED',
        actor=actor,reasonCode=code,userMessage=message,alternatives=alternatives}}))
    return ngx.exit(status)
end
local function reject(status, code)
    return stop(status, code, 'OPERATOR', 'Verifica la richiesta della fonte API.')
end

