-- nginx treats ngx.exit(408) as a client timeout and closes the socket.
-- Map only the outgoing status, after classifying the owner's original reply.
local function owner_exit_status(status)
    if status == 408 then return 503 end
    return status
end
