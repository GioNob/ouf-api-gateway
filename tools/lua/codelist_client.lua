local pem, key = os.getenv('OUF_CODELIST_CLIENT_CERT'), os.getenv('OUF_CODELIST_CLIENT_KEY')
if pem == nil and key == nil then
    -- Read both files for each call so a worker observes rotation without a reload.
    local function read_pem(path)
        local file = io.open(path, 'rb')
        if not file then return nil end
        local data = file:read(65537)
        file:close()
        if data and #data <= 65536 then return data end
    end
    pem = read_pem('/lab/gateway.pem')
    key = read_pem('/lab/gateway.key')
end
if not pem or pem == '' or not key or key == '' then return reply(503) end
